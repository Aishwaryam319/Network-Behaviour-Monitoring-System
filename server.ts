import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { db } from './server/db.ts';
import { evaluateAndRecordActivity } from './server/detector.ts';
import {
  generateSimulatedTick,
  resetAndSeedDemoData,
  simulateScenario,
  type ScenarioType,
} from './server/simulator.ts';

const PORT = Number(process.env.PORT) || 3000;
const app = express();
app.use(express.json());

let monitoringTimer: ReturnType<typeof setInterval> | null = null;
let monitoringActive = false;

function startMonitoringLoop() {
  if (monitoringTimer) return;
  monitoringActive = true;
  // Generate an immediate tick so the user sees instant feedback
  generateSimulatedTick();
  monitoringTimer = setInterval(() => {
    generateSimulatedTick();
  }, 2500);
}

function stopMonitoringLoop() {
  if (monitoringTimer) {
    clearInterval(monitoringTimer);
    monitoringTimer = null;
  }
  monitoringActive = false;
}

// Start monitoring automatically on boot? No — let user control Start / Stop Monitoring cleanly,
// or keep initial state stopped with pre-seeded demo data ready to inspect and "Start Monitoring" live.

app.get('/api/dashboard', (_req: Request, res: Response) => {
  try {
    const devStats = db
      .prepare(
        `SELECT
          COUNT(*) as total_devices,
          SUM(CASE WHEN is_known = 0 THEN 1 ELSE 0 END) as unknown_devices
         FROM devices`
      )
      .get() as { total_devices: number; unknown_devices: number | null };

    const actStats = db
      .prepare(
        `SELECT
          COUNT(*) as total_activities,
          SUM(CASE WHEN is_suspicious = 0 THEN 1 ELSE 0 END) as normal_activities,
          SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) as suspicious_activities
         FROM network_activities`
      )
      .get() as {
      total_activities: number;
      normal_activities: number | null;
      suspicious_activities: number | null;
    };

    const alertStats = db
      .prepare(
        `SELECT
          SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) as critical_alerts,
          SUM(CASE WHEN status = 'Open' THEN 1 ELSE 0 END) as open_alerts
         FROM security_alerts`
      )
      .get() as { critical_alerts: number | null; open_alerts: number | null };

    const protocolBreakdown = db
      .prepare(
        `SELECT protocol, COUNT(*) as count
         FROM network_activities
         GROUP BY protocol
         ORDER BY count DESC`
      )
      .all() as Array<{ protocol: string; count: number }>;

    const severityBreakdown = db
      .prepare(
        `SELECT severity, COUNT(*) as count
         FROM security_alerts
         GROUP BY severity`
      )
      .all() as Array<{ severity: string; count: number }>;

    // Last 12 chronological activity slices grouped by day or 15-min bucket for recent activity chart
    const timeline = db
      .prepare(
        `SELECT
          substr(timestamp, 1, 10) as bucket,
          SUM(CASE WHEN is_suspicious = 0 THEN 1 ELSE 0 END) as normal,
          SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) as suspicious
         FROM network_activities
         GROUP BY bucket
         ORDER BY bucket ASC
         LIMIT 14`
      )
      .all() as Array<{ bucket: string; normal: number; suspicious: number }>;

    res.json({
      total_devices: devStats.total_devices ?? 0,
      unknown_devices: devStats.unknown_devices ?? 0,
      total_activities: actStats.total_activities ?? 0,
      normal_activities: actStats.normal_activities ?? 0,
      suspicious_activities: actStats.suspicious_activities ?? 0,
      critical_alerts: alertStats.critical_alerts ?? 0,
      open_alerts: alertStats.open_alerts ?? 0,
      monitoring_active: monitoringActive,
      traffic_mode: 'Simulated',
      protocol_breakdown: protocolBreakdown,
      severity_breakdown: severityBreakdown,
      timeline,
    });
  } catch (err) {
    console.error('Dashboard query error:', err);
    res.status(500).json({ error: 'Failed to load dashboard summary.' });
  }
});

app.post('/api/monitoring/start', (_req: Request, res: Response) => {
  startMonitoringLoop();
  res.json({ monitoring_active: monitoringActive, traffic_mode: 'Simulated' });
});

app.post('/api/monitoring/stop', (_req: Request, res: Response) => {
  stopMonitoringLoop();
  res.json({ monitoring_active: monitoringActive, traffic_mode: 'Simulated' });
});

app.post('/api/demo/reset', (_req: Request, res: Response) => {
  try {
    const wasRunning = monitoringActive;
    stopMonitoringLoop();
    const result = resetAndSeedDemoData();
    if (wasRunning) {
      startMonitoringLoop();
    }
    res.json({ ...result, monitoring_active: monitoringActive });
  } catch (err) {
    console.error('Reset demo error:', err);
    res.status(500).json({ error: 'Failed to reset demo data.' });
  }
});

app.post('/api/simulate', (req: Request, res: Response) => {
  try {
    const scenario = String(req.body?.scenario ?? 'normal') as ScenarioType;
    const allowed: ScenarioType[] = [
      'normal',
      'high_connection_rate',
      'repeated_failed_attempts',
      'unknown_device',
      'high_traffic_volume',
      'abnormal_connection_pattern',
    ];
    if (!allowed.includes(scenario)) {
      res.status(400).json({ error: 'Unsupported simulation scenario.' });
      return;
    }
    const result = simulateScenario(scenario);
    res.json(result);
  } catch (err) {
    console.error('Simulation error:', err);
    res.status(500).json({ error: 'Failed to run traffic simulation.' });
  }
});

app.get('/api/activities', (req: Request, res: Response) => {
  try {
    const ip = typeof req.query.ip === 'string' ? req.query.ip.trim() : '';
    const protocol = typeof req.query.protocol === 'string' ? req.query.protocol.trim() : '';
    const severity = typeof req.query.severity === 'string' ? req.query.severity.trim() : '';
    const suspicious = typeof req.query.suspicious === 'string' ? req.query.suspicious.trim() : '';
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);

    const conditions: string[] = [];
    const params: (string | number)[] = [];

    if (ip) {
      conditions.push('(source_ip LIKE ? OR destination_ip LIKE ?)');
      params.push(`%${ip}%`, `%${ip}%`);
    }
    if (protocol && protocol !== 'ALL') {
      conditions.push('protocol = ?');
      params.push(protocol);
    }
    if (severity && severity !== 'ALL') {
      conditions.push('severity = ?');
      params.push(severity);
    }
    if (suspicious === '1' || suspicious === '0') {
      conditions.push('is_suspicious = ?');
      params.push(Number(suspicious));
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const rows = db
      .prepare(
        `SELECT * FROM network_activities
         ${whereClause}
         ORDER BY timestamp DESC, id DESC
         LIMIT ?`
      )
      .all(...params, limit);

    res.json(rows);
  } catch (err) {
    console.error('Activities query error:', err);
    res.status(500).json({ error: 'Failed to load network activities.' });
  }
});

app.post('/api/activities', (req: Request, res: Response) => {
  try {
    const {
      source_ip,
      destination_ip,
      destination_port = 443,
      protocol = 'TCP',
      packet_size = 512,
      connection_status = 'Success',
      traffic_source = 'Simulated',
    } = req.body ?? {};

    if (!source_ip || !destination_ip) {
      res.status(400).json({ error: 'source_ip and destination_ip are required.' });
      return;
    }

    const validProtocols = ['TCP', 'UDP', 'ICMP'];
    const validStatuses = ['Success', 'Failed', 'Blocked', 'Timeout'];
    if (!validProtocols.includes(protocol) || !validStatuses.includes(connection_status)) {
      res.status(400).json({ error: 'Invalid protocol or connection_status.' });
      return;
    }

    const outcome = evaluateAndRecordActivity({
      source_ip: String(source_ip).trim(),
      destination_ip: String(destination_ip).trim(),
      destination_port: Number(destination_port) || 443,
      protocol,
      packet_size: Math.max(Number(packet_size) || 64, 1),
      timestamp: new Date().toISOString(),
      connection_status,
      traffic_source: traffic_source === 'Live Capture' ? 'Live Capture' : 'Simulated',
    });

    res.status(201).json(outcome);
  } catch (err) {
    console.error('Insert activity error:', err);
    res.status(500).json({ error: 'Failed to record network activity.' });
  }
});

app.get('/api/alerts', (req: Request, res: Response) => {
  try {
    const severity = typeof req.query.severity === 'string' ? req.query.severity.trim() : '';
    const status = typeof req.query.status === 'string' ? req.query.status.trim() : '';
    const ip = typeof req.query.ip === 'string' ? req.query.ip.trim() : '';

    const conditions: string[] = [];
    const params: string[] = [];

    if (severity && severity !== 'ALL') {
      conditions.push('severity = ?');
      params.push(severity);
    }
    if (status && status !== 'ALL') {
      conditions.push('status = ?');
      params.push(status);
    }
    if (ip) {
      conditions.push('source_ip LIKE ?');
      params.push(`%${ip}%`);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const rows = db
      .prepare(
        `SELECT * FROM security_alerts
         ${whereClause}
         ORDER BY detected_at DESC, id DESC
         LIMIT 200`
      )
      .all(...params);

    res.json(rows);
  } catch (err) {
    console.error('Alerts query error:', err);
    res.status(500).json({ error: 'Failed to load security alerts.' });
  }
});

app.patch('/api/alerts/:id', (req: Request, res: Response) => {
  try {
    const id = Number(req.params.id);
    const status = String(req.body?.status ?? '');
    if (!['Open', 'Acknowledged', 'Resolved'].includes(status)) {
      res.status(400).json({ error: 'Invalid alert status.' });
      return;
    }
    const result = db.prepare('UPDATE security_alerts SET status = ? WHERE id = ?').run(status, id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }
    const updated = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(id);
    res.json(updated);
  } catch (err) {
    console.error('Update alert error:', err);
    res.status(500).json({ error: 'Failed to update alert.' });
  }
});

app.get('/api/devices', (_req: Request, res: Response) => {
  try {
    const rows = db
      .prepare(
        `SELECT
          d.*,
          (SELECT COUNT(*) FROM network_activities na WHERE na.source_ip = d.ip_address) as activity_count,
          (SELECT COUNT(*) FROM security_alerts sa WHERE sa.source_ip = d.ip_address AND sa.status = 'Open') as alert_count
         FROM devices d
         ORDER BY d.is_known ASC, d.last_seen DESC`
      )
      .all();
    res.json(rows);
  } catch (err) {
    console.error('Devices query error:', err);
    res.status(500).json({ error: 'Failed to load devices.' });
  }
});

app.patch('/api/devices/:id', (req: Request, res: Response) => {
  try {
    const id = Number(req.params.id);
    const existing = db.prepare('SELECT * FROM devices WHERE id = ?').get(id);
    if (!existing) {
      res.status(404).json({ error: 'Device not found.' });
      return;
    }

    const isKnown = req.body?.is_known;
    const status = req.body?.status;

    if (typeof isKnown === 'number' && (isKnown === 0 || isKnown === 1)) {
      db.prepare('UPDATE devices SET is_known = ? WHERE id = ?').run(isKnown, id);
    }
    if (typeof status === 'string' && ['Active', 'Flagged', 'Quarantined'].includes(status)) {
      db.prepare('UPDATE devices SET status = ? WHERE id = ?').run(status, id);
    }

    const updated = db.prepare('SELECT * FROM devices WHERE id = ?').get(id);
    res.json(updated);
  } catch (err) {
    console.error('Update device error:', err);
    res.status(500).json({ error: 'Failed to update device.' });
  }
});

app.get('/api/rules', (_req: Request, res: Response) => {
  try {
    const rows = db.prepare('SELECT * FROM detection_rules ORDER BY id ASC').all();
    res.json(rows);
  } catch (err) {
    console.error('Rules query error:', err);
    res.status(500).json({ error: 'Failed to load detection rules.' });
  }
});

app.patch('/api/rules/:id', (req: Request, res: Response) => {
  try {
    const id = Number(req.params.id);
    const thresholdValue = Number(req.body?.threshold_value);
    const severity = String(req.body?.severity ?? '');
    const enabled = req.body?.enabled ? 1 : 0;

    if (!Number.isFinite(thresholdValue) || thresholdValue < 1) {
      res.status(400).json({ error: 'threshold_value must be a positive number.' });
      return;
    }
    if (!['Low', 'Medium', 'High', 'Critical'].includes(severity)) {
      res.status(400).json({ error: 'Invalid severity level.' });
      return;
    }

    const result = db
      .prepare(
        `UPDATE detection_rules
         SET threshold_value = ?, severity = ?, enabled = ?
         WHERE id = ?`
      )
      .run(Math.round(thresholdValue), severity, enabled, id);

    if (result.changes === 0) {
      res.status(404).json({ error: 'Detection rule not found.' });
      return;
    }
    const updated = db.prepare('SELECT * FROM detection_rules WHERE id = ?').get(id);
    res.json(updated);
  } catch (err) {
    console.error('Update rule error:', err);
    res.status(500).json({ error: 'Failed to update detection rule.' });
  }
});

app.get('/api/reports/daily', (_req: Request, res: Response) => {
  try {
    const rows = db
      .prepare(
        `SELECT
          substr(na.timestamp, 1, 10) as day,
          COUNT(*) as total_activities,
          SUM(CASE WHEN na.is_suspicious = 0 THEN 1 ELSE 0 END) as normal_activities,
          SUM(CASE WHEN na.is_suspicious = 1 THEN 1 ELSE 0 END) as suspicious_activities,
          COALESCE(SUM(na.packet_size), 0) as total_bytes,
          (
            SELECT COUNT(*) FROM security_alerts sa
            WHERE substr(sa.detected_at, 1, 10) = substr(na.timestamp, 1, 10)
          ) as alert_count
         FROM network_activities na
         GROUP BY day
         ORDER BY day DESC`
      )
      .all();
    res.json(rows);
  } catch (err) {
    console.error('Daily report query error:', err);
    res.status(500).json({ error: 'Failed to generate daily report.' });
  }
});

function escapeCsv(val: unknown): string {
  const str = String(val ?? '');
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

app.get('/api/reports/export.csv', (req: Request, res: Response) => {
  try {
    const ip = typeof req.query.ip === 'string' ? req.query.ip.trim() : '';
    const protocol = typeof req.query.protocol === 'string' ? req.query.protocol.trim() : '';
    const severity = typeof req.query.severity === 'string' ? req.query.severity.trim() : '';

    const conditions: string[] = [];
    const params: string[] = [];
    if (ip) {
      conditions.push('(source_ip LIKE ? OR destination_ip LIKE ?)');
      params.push(`%${ip}%`, `%${ip}%`);
    }
    if (protocol && protocol !== 'ALL') {
      conditions.push('protocol = ?');
      params.push(protocol);
    }
    if (severity && severity !== 'ALL') {
      conditions.push('severity = ?');
      params.push(severity);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const rows = db
      .prepare(
        `SELECT id, timestamp, source_ip, destination_ip, destination_port, protocol, packet_size, connection_status, is_suspicious, severity, anomaly_reason, traffic_source
         FROM network_activities
         ${whereClause}
         ORDER BY timestamp DESC, id DESC`
      )
      .all(...params) as Array<Record<string, unknown>>;

    const headers = [
      'id',
      'timestamp',
      'source_ip',
      'destination_ip',
      'destination_port',
      'protocol',
      'packet_size_bytes',
      'connection_status',
      'is_suspicious',
      'severity',
      'anomaly_reason',
      'traffic_source',
    ];

    const lines = [headers.join(',')];
    for (const row of rows) {
      lines.push(
        [
          row.id,
          row.timestamp,
          row.source_ip,
          row.destination_ip,
          row.destination_port,
          row.protocol,
          row.packet_size,
          row.connection_status,
          row.is_suspicious ? 'Yes' : 'No',
          row.severity,
          row.anomaly_reason ?? '',
          row.traffic_source,
        ]
          .map(escapeCsv)
          .join(',')
      );
    }

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="network-behaviour-report.csv"');
    res.send(lines.join('\n'));
  } catch (err) {
    console.error('CSV export error:', err);
    res.status(500).json({ error: 'Failed to export CSV report.' });
  }
});

async function startServer() {
  const distDir = path.resolve(process.cwd(), 'dist');
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(distDir);

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NetGuard server listening on http://localhost:${PORT}`);
  });
}

startServer();
