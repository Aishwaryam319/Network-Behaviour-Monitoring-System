import { db } from './db.ts';

export interface IncomingPacket {
  source_ip: string;
  destination_ip: string;
  destination_port: number;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  packet_size: number;
  timestamp: string;
  connection_status: 'Success' | 'Failed' | 'Blocked' | 'Timeout';
  traffic_source?: 'Simulated' | 'Live Capture';
}

interface RuleRow {
  rule_key: string;
  rule_name: string;
  threshold_value: number;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  enabled: number;
}

const HIGH_RISK_PORTS = new Set([23, 135, 445, 3389, 4444, 5900, 31337]);

const SEVERITY_RANK: Record<string, number> = {
  Normal: 0,
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

function higherSeverity(
  a: 'Normal' | 'Low' | 'Medium' | 'High' | 'Critical',
  b: 'Normal' | 'Low' | 'Medium' | 'High' | 'Critical'
): 'Normal' | 'Low' | 'Medium' | 'High' | 'Critical' {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

function generatePseudoMac(ip: string): string {
  const parts = ip.split('.').map((n) => Number(n) || 0);
  const hex = (n: number) => (n % 256).toString(16).padStart(2, '0').toUpperCase();
  return `02:4A:${hex(parts[0] ?? 10)}:${hex(parts[1] ?? 0)}:${hex(parts[2] ?? 1)}:${hex(parts[3] ?? 99)}`;
}

export interface DetectionFinding {
  alert_type: string;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  description: string;
}

export function evaluateAndRecordActivity(packet: IncomingPacket): {
  activityId: number;
  isSuspicious: boolean;
  severity: 'Normal' | 'Low' | 'Medium' | 'High' | 'Critical';
  findings: DetectionFinding[];
} {
  const trafficSource = packet.traffic_source ?? 'Simulated';
  const tsMs = new Date(packet.timestamp).getTime();
  const oneMinAgoIso = new Date(tsMs - 60_000).toISOString();
  const twoMinAgoIso = new Date(tsMs - 120_000).toISOString();

  const rulesRows = db
    .prepare('SELECT rule_key, rule_name, threshold_value, severity, enabled FROM detection_rules')
    .all() as unknown as RuleRow[];
  const ruleMap = new Map<string, RuleRow>();
  for (const r of rulesRows) {
    ruleMap.set(r.rule_key, r);
  }

  const findings: DetectionFinding[] = [];
  let maxSeverity: 'Normal' | 'Low' | 'Medium' | 'High' | 'Critical' = 'Normal';

  // 1. Check Unknown Device
  const existingDevice = db
    .prepare('SELECT id, is_known, status FROM devices WHERE ip_address = ?')
    .get(packet.source_ip) as { id: number; is_known: number; status: string } | undefined;

  if (!existingDevice) {
    db.prepare(
      `INSERT INTO devices (ip_address, mac_address, hostname, device_type, is_known, first_seen, last_seen, status)
       VALUES (?, ?, ?, ?, 0, ?, ?, 'Flagged')`
    ).run(
      packet.source_ip,
      generatePseudoMac(packet.source_ip),
      `unregistered-${packet.source_ip.replace(/\./g, '-')}`,
      'Unknown',
      packet.timestamp,
      packet.timestamp
    );
  } else {
    db.prepare('UPDATE devices SET last_seen = ? WHERE id = ?').run(
      packet.timestamp,
      existingDevice.id
    );
  }

  const unknownRule = ruleMap.get('unknown_device');
  if (unknownRule?.enabled && (!existingDevice || existingDevice.is_known === 0)) {
    const sev = unknownRule.severity;
    findings.push({
      alert_type: 'Unknown Device',
      severity: sev,
      description: `Unregistered device ${packet.source_ip} initiated ${packet.protocol} traffic to ${packet.destination_ip}:${packet.destination_port}.`,
    });
    maxSeverity = higherSeverity(maxSeverity, sev);
  }

  // 2. Check High Connection Rate (> threshold in 1 min)
  const rateRule = ruleMap.get('high_connection_rate');
  if (rateRule?.enabled) {
    const countRow = db
      .prepare(
        `SELECT COUNT(*) as cnt FROM network_activities
         WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?`
      )
      .get(packet.source_ip, oneMinAgoIso, packet.timestamp) as { cnt: number };

    const totalInWindow = (countRow?.cnt ?? 0) + 1;
    if (totalInWindow > rateRule.threshold_value) {
      const sev: 'Low' | 'Medium' | 'High' | 'Critical' =
        totalInWindow > rateRule.threshold_value * 1.5 ? 'Critical' : rateRule.severity;
      findings.push({
        alert_type: 'High Connection Rate',
        severity: sev,
        description: `Source ${packet.source_ip} generated ${totalInWindow} connection requests in 60s (threshold: ${rateRule.threshold_value}).`,
      });
      maxSeverity = higherSeverity(maxSeverity, sev);
    }
  }

  // 3. Check Repeated Failed Connection Attempts
  const failedRule = ruleMap.get('repeated_failed_attempts');
  const isFailure =
    packet.connection_status === 'Failed' ||
    packet.connection_status === 'Blocked' ||
    packet.connection_status === 'Timeout';

  if (failedRule?.enabled && isFailure) {
    const failRow = db
      .prepare(
        `SELECT COUNT(*) as cnt FROM network_activities
         WHERE source_ip = ? AND connection_status IN ('Failed', 'Blocked', 'Timeout')
         AND timestamp >= ? AND timestamp <= ?`
      )
      .get(packet.source_ip, twoMinAgoIso, packet.timestamp) as { cnt: number };

    const totalFails = (failRow?.cnt ?? 0) + 1;
    if (totalFails >= failedRule.threshold_value) {
      const sev: 'Low' | 'Medium' | 'High' | 'Critical' =
        totalFails >= failedRule.threshold_value + 3 ? 'Critical' : failedRule.severity;
      findings.push({
        alert_type: 'Repeated Failed Logins',
        severity: sev,
        description: `Source ${packet.source_ip} recorded ${totalFails} failed/blocked connection attempts within 2 minutes (threshold: ${failedRule.threshold_value}).`,
      });
      maxSeverity = higherSeverity(maxSeverity, sev);
    }
  }

  // 4. Check Unusually High Network Traffic
  const volumeRule = ruleMap.get('high_traffic_volume');
  if (volumeRule?.enabled) {
    const byteRow = db
      .prepare(
        `SELECT COALESCE(SUM(packet_size), 0) as total_bytes FROM network_activities
         WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?`
      )
      .get(packet.source_ip, oneMinAgoIso, packet.timestamp) as { total_bytes: number };

    const rollingBytes = (byteRow?.total_bytes ?? 0) + packet.packet_size;
    const rollingLimit = volumeRule.threshold_value * 5;

    if (packet.packet_size > volumeRule.threshold_value || rollingBytes > rollingLimit) {
      const sev: 'High' | 'Critical' =
        packet.packet_size > volumeRule.threshold_value * 1.8 || rollingBytes > rollingLimit * 1.5
          ? 'Critical'
          : 'High';
      findings.push({
        alert_type: 'High Traffic Volume',
        severity: sev,
        description: `Large data burst from ${packet.source_ip}: packet ${packet.packet_size.toLocaleString()} bytes (1-min window: ${rollingBytes.toLocaleString()} bytes).`,
      });
      maxSeverity = higherSeverity(maxSeverity, sev);
    }
  }

  // 5. Check Abnormal Connection Patterns (port scanning or high-risk ports)
  const patternRule = ruleMap.get('abnormal_connection_pattern');
  if (patternRule?.enabled) {
    const portRows = db
      .prepare(
        `SELECT DISTINCT destination_port FROM network_activities
         WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?`
      )
      .all(packet.source_ip, twoMinAgoIso, packet.timestamp) as Array<{
      destination_port: number;
    }>;

    const distinctPorts = new Set(portRows.map((p) => p.destination_port));
    distinctPorts.add(packet.destination_port);

    if (distinctPorts.size >= patternRule.threshold_value) {
      findings.push({
        alert_type: 'Abnormal Connection Pattern',
        severity: patternRule.severity,
        description: `Potential port scan from ${packet.source_ip}: probed ${distinctPorts.size} distinct destination ports in 2 minutes (threshold: ${patternRule.threshold_value}).`,
      });
      maxSeverity = higherSeverity(maxSeverity, patternRule.severity);
    } else if (HIGH_RISK_PORTS.has(packet.destination_port) && packet.connection_status !== 'Success') {
      const sev: 'Medium' | 'High' = packet.destination_port === 4444 || packet.destination_port === 31337 ? 'High' : 'Medium';
      findings.push({
        alert_type: 'Abnormal Connection Pattern',
        severity: sev,
        description: `Unusual connection attempt from ${packet.source_ip} to sensitive port ${packet.destination_port} (${packet.protocol}).`,
      });
      maxSeverity = higherSeverity(maxSeverity, sev);
    }
  }

  const isSuspicious = findings.length > 0 ? 1 : 0;
  const anomalyReason = findings.length > 0 ? findings.map((f) => f.alert_type).join(', ') : null;

  const insertActivity = db.prepare(`
    INSERT INTO network_activities (
      source_ip, destination_ip, destination_port, protocol, packet_size,
      timestamp, connection_status, is_suspicious, severity, anomaly_reason, traffic_source
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const result = insertActivity.run(
    packet.source_ip,
    packet.destination_ip,
    packet.destination_port,
    packet.protocol,
    packet.packet_size,
    packet.timestamp,
    packet.connection_status,
    isSuspicious,
    maxSeverity,
    anomalyReason,
    trafficSource
  );

  const activityId = Number(result.lastInsertRowid);

  // Deduplicate rapid repeated alerts for the same IP + alert_type within 30s so tables stay readable
  const thirtySecAgoIso = new Date(tsMs - 30_000).toISOString();
  const recentAlertStmt = db.prepare(`
    SELECT id FROM security_alerts
    WHERE source_ip = ? AND alert_type = ? AND detected_at >= ?
    LIMIT 1
  `);
  const insertAlertStmt = db.prepare(`
    INSERT INTO security_alerts (
      activity_id, source_ip, alert_type, severity, description, detected_at, status, traffic_source
    ) VALUES (?, ?, ?, ?, ?, ?, 'Open', ?)
  `);

  for (const finding of findings) {
    const existingRecent = recentAlertStmt.get(
      packet.source_ip,
      finding.alert_type,
      thirtySecAgoIso
    );
    if (!existingRecent) {
      insertAlertStmt.run(
        activityId,
        packet.source_ip,
        finding.alert_type,
        finding.severity,
        finding.description,
        packet.timestamp,
        trafficSource
      );
    }
  }

  if (isSuspicious && existingDevice && existingDevice.status === 'Active' && SEVERITY_RANK[maxSeverity] >= 3) {
    db.prepare(`UPDATE devices SET status = 'Flagged' WHERE id = ?`).run(existingDevice.id);
  }

  return {
    activityId,
    isSuspicious: isSuspicious === 1,
    severity: maxSeverity,
    findings,
  };
}
