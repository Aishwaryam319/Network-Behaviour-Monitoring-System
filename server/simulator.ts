import { db, DEFAULT_RULES, ensureDefaultRules } from './db.ts';
import { evaluateAndRecordActivity, type IncomingPacket } from './detector.ts';

const KNOWN_DEVICES = [
  {
    ip_address: '192.168.1.1',
    mac_address: '00:1A:2B:3C:4D:01',
    hostname: 'core-gateway.lan',
    device_type: 'Router',
  },
  {
    ip_address: '192.168.1.10',
    mac_address: '00:1A:2B:3C:4D:10',
    hostname: 'sec-admin-ws01',
    device_type: 'Workstation',
  },
  {
    ip_address: '192.168.1.15',
    mac_address: '00:1A:2B:3C:4D:15',
    hostname: 'finance-pc-04',
    device_type: 'Workstation',
  },
  {
    ip_address: '192.168.1.20',
    mac_address: '00:1A:2B:3C:4D:20',
    hostname: 'app-web-srv01',
    device_type: 'Server',
  },
  {
    ip_address: '192.168.1.25',
    mac_address: '00:1A:2B:3C:4D:25',
    hostname: 'db-primary-01',
    device_type: 'Server',
  },
  {
    ip_address: '192.168.1.30',
    mac_address: '00:1A:2B:3C:4D:30',
    hostname: 'lab-node-02',
    device_type: 'Server',
  },
  {
    ip_address: '192.168.1.42',
    mac_address: '00:1A:2B:3C:4D:42',
    hostname: 'hr-terminal-09',
    device_type: 'Workstation',
  },
  {
    ip_address: '192.168.1.50',
    mac_address: '00:1A:2B:3C:4D:50',
    hostname: 'office-printer-01',
    device_type: 'IoT Sensor',
  },
];

const SERVER_TARGETS = [
  { ip: '192.168.1.20', port: 443, protocol: 'TCP' as const },
  { ip: '192.168.1.25', port: 5432, protocol: 'TCP' as const },
  { ip: '192.168.1.1', port: 53, protocol: 'UDP' as const },
  { ip: '192.168.1.1', port: 123, protocol: 'UDP' as const },
  { ip: '192.168.1.20', port: 80, protocol: 'TCP' as const },
  { ip: '192.168.1.1', port: 0, protocol: 'ICMP' as const },
];

function randInt(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function pick<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

export function resetAndSeedDemoData(): { seededActivities: number; seededAlerts: number } {
  db.exec(`
    DELETE FROM security_alerts;
    DELETE FROM network_activities;
    DELETE FROM devices;
    DELETE FROM detection_rules;
  `);

  ensureDefaultRules();
  // Ensure default thresholds are restored
  const resetRuleStmt = db.prepare(`
    UPDATE detection_rules
    SET threshold_value = ?, severity = ?, enabled = ?
    WHERE rule_key = ?
  `);
  for (const r of DEFAULT_RULES) {
    resetRuleStmt.run(r.threshold_value, r.severity, r.enabled, r.rule_key);
  }

  const now = Date.now();
  const fiveDaysAgo = new Date(now - 5 * 86_400_000).toISOString();

  const insertDevice = db.prepare(`
    INSERT INTO devices (ip_address, mac_address, hostname, device_type, is_known, first_seen, last_seen, status)
    VALUES (?, ?, ?, ?, 1, ?, ?, 'Active')
  `);
  for (const dev of KNOWN_DEVICES) {
    insertDevice.run(dev.ip_address, dev.mac_address, dev.hostname, dev.device_type, fiveDaysAgo, fiveDaysAgo);
  }

  const packets: IncomingPacket[] = [];

  // Historical baseline across the past 4 days (for multi-day reports & charts)
  const workstationIps = ['192.168.1.10', '192.168.1.15', '192.168.1.30', '192.168.1.42', '192.168.1.50'];
  for (let dayOffset = 4; dayOffset >= 1; dayOffset--) {
    const dayBase = now - dayOffset * 86_400_000;
    for (let i = 0; i < 12; i++) {
      const target = pick(SERVER_TARGETS);
      packets.push({
        source_ip: pick(workstationIps),
        destination_ip: target.ip,
        destination_port: target.port,
        protocol: target.protocol,
        packet_size: randInt(128, 1950),
        timestamp: new Date(dayBase + i * 1_800_000 + randInt(1000, 60000)).toISOString(),
        connection_status: 'Success',
        traffic_source: 'Simulated',
      });
    }
    // One historical anomaly per day so daily reports show normal vs suspicious trends
    if (dayOffset === 3) {
      packets.push({
        source_ip: '192.168.1.30',
        destination_ip: '192.168.1.25',
        destination_port: 5432,
        protocol: 'TCP',
        packet_size: 24500,
        timestamp: new Date(dayBase + 4 * 3_600_000).toISOString(),
        connection_status: 'Success',
        traffic_source: 'Simulated',
      });
    }
    if (dayOffset === 2) {
      for (let f = 0; f < 5; f++) {
        packets.push({
          source_ip: '192.168.1.42',
          destination_ip: '192.168.1.20',
          destination_port: 22,
          protocol: 'TCP',
          packet_size: 256,
          timestamp: new Date(dayBase + 6 * 3_600_000 + f * 5_000).toISOString(),
          connection_status: 'Failed',
          traffic_source: 'Simulated',
        });
      }
    }
  }

  // Today's baseline normal traffic (last 2 hours)
  for (let i = 0; i < 20; i++) {
    const target = pick(SERVER_TARGETS);
    packets.push({
      source_ip: pick(workstationIps),
      destination_ip: target.ip,
      destination_port: target.port,
      protocol: target.protocol,
      packet_size: randInt(96, 1650),
      timestamp: new Date(now - (110 - i * 4) * 60_000).toISOString(),
      connection_status: 'Success',
      traffic_source: 'Simulated',
    });
  }

  // Scenario 1: Unusually high number of connection requests from one IP (> 20/min)
  const burstStart = now - 25 * 60_000;
  for (let i = 0; i < 23; i++) {
    packets.push({
      source_ip: '192.168.1.15',
      destination_ip: '192.168.1.20',
      destination_port: 443,
      protocol: 'TCP',
      packet_size: randInt(280, 640),
      timestamp: new Date(burstStart + i * 1_500).toISOString(),
      connection_status: 'Success',
      traffic_source: 'Simulated',
    });
  }

  // Scenario 2: Repeated failed connection attempts (>= 5 failed attempts in 2 min)
  const failStart = now - 16 * 60_000;
  for (let i = 0; i < 6; i++) {
    packets.push({
      source_ip: '192.168.1.42',
      destination_ip: '192.168.1.25',
      destination_port: 22,
      protocol: 'TCP',
      packet_size: 210,
      timestamp: new Date(failStart + i * 8_000).toISOString(),
      connection_status: i % 2 === 0 ? 'Failed' : 'Blocked',
      traffic_source: 'Simulated',
    });
  }

  // Scenario 3: Unknown device detected on the network
  packets.push({
    source_ip: '192.168.1.187',
    destination_ip: '192.168.1.25',
    destination_port: 5432,
    protocol: 'TCP',
    packet_size: 1120,
    timestamp: new Date(now - 11 * 60_000).toISOString(),
    connection_status: 'Blocked',
    traffic_source: 'Simulated',
  });

  // Scenario 4: Unusually high network traffic volume (large packet payload > 12,000 bytes)
  packets.push({
    source_ip: '192.168.1.30',
    destination_ip: '192.168.1.1',
    destination_port: 443,
    protocol: 'TCP',
    packet_size: 32400,
    timestamp: new Date(now - 7 * 60_000).toISOString(),
    connection_status: 'Success',
    traffic_source: 'Simulated',
  });

  // Scenario 5: Abnormal connection patterns (port scan across 7 ports + unknown device 10.0.4.99)
  const scanStart = now - 3 * 60_000;
  const scanPorts = [21, 22, 23, 80, 443, 3389, 4444];
  scanPorts.forEach((port, idx) => {
    packets.push({
      source_ip: '10.0.4.99',
      destination_ip: '192.168.1.20',
      destination_port: port,
      protocol: 'TCP',
      packet_size: 180,
      timestamp: new Date(scanStart + idx * 4_000).toISOString(),
      connection_status: port === 80 || port === 443 ? 'Success' : 'Blocked',
      traffic_source: 'Simulated',
    });
  });

  // Sort chronologically before running through rule-based detector
  packets.sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  for (const packet of packets) {
    evaluateAndRecordActivity(packet);
  }

  const actCount = db.prepare('SELECT COUNT(*) as c FROM network_activities').get() as { c: number };
  const alertCount = db.prepare('SELECT COUNT(*) as c FROM security_alerts').get() as { c: number };
  return { seededActivities: actCount.c, seededAlerts: alertCount.c };
}

export type ScenarioType =
  | 'normal'
  | 'high_connection_rate'
  | 'repeated_failed_attempts'
  | 'unknown_device'
  | 'high_traffic_volume'
  | 'abnormal_connection_pattern';

export function simulateScenario(scenario: ScenarioType): {
  generated: number;
  alertsTriggered: number;
} {
  const now = Date.now();
  const packets: IncomingPacket[] = [];

  if (scenario === 'normal') {
    const target = pick(SERVER_TARGETS);
    const knownIps = ['192.168.1.10', '192.168.1.15', '192.168.1.30', '192.168.1.50'];
    packets.push({
      source_ip: pick(knownIps),
      destination_ip: target.ip,
      destination_port: target.port,
      protocol: target.protocol,
      packet_size: randInt(120, 1800),
      timestamp: new Date(now).toISOString(),
      connection_status: 'Success',
      traffic_source: 'Simulated',
    });
  } else if (scenario === 'high_connection_rate') {
    for (let i = 0; i < 22; i++) {
      packets.push({
        source_ip: '192.168.1.15',
        destination_ip: '192.168.1.20',
        destination_port: 443,
        protocol: 'TCP',
        packet_size: randInt(240, 520),
        timestamp: new Date(now + i * 250).toISOString(),
        connection_status: 'Success',
        traffic_source: 'Simulated',
      });
    }
  } else if (scenario === 'repeated_failed_attempts') {
    for (let i = 0; i < 6; i++) {
      packets.push({
        source_ip: '192.168.1.42',
        destination_ip: '192.168.1.25',
        destination_port: 22,
        protocol: 'TCP',
        packet_size: 216,
        timestamp: new Date(now + i * 300).toISOString(),
        connection_status: 'Failed',
        traffic_source: 'Simulated',
      });
    }
  } else if (scenario === 'unknown_device') {
    const randomOctet = randInt(150, 240);
    packets.push({
      source_ip: `192.168.1.${randomOctet}`,
      destination_ip: '192.168.1.25',
      destination_port: 5432,
      protocol: 'TCP',
      packet_size: 980,
      timestamp: new Date(now).toISOString(),
      connection_status: 'Blocked',
      traffic_source: 'Simulated',
    });
  } else if (scenario === 'high_traffic_volume') {
    packets.push({
      source_ip: '192.168.1.30',
      destination_ip: '192.168.1.1',
      destination_port: 443,
      protocol: 'TCP',
      packet_size: randInt(24500, 42000),
      timestamp: new Date(now).toISOString(),
      connection_status: 'Success',
      traffic_source: 'Simulated',
    });
  } else if (scenario === 'abnormal_connection_pattern') {
    const ports = [21, 22, 23, 135, 445, 3389, 4444];
    for (let i = 0; i < ports.length; i++) {
      packets.push({
        source_ip: '10.0.4.99',
        destination_ip: '192.168.1.20',
        destination_port: ports[i],
        protocol: 'TCP',
        packet_size: 164,
        timestamp: new Date(now + i * 250).toISOString(),
        connection_status: 'Blocked',
        traffic_source: 'Simulated',
      });
    }
  }

  let alertsTriggered = 0;
  for (const pkt of packets) {
    const res = evaluateAndRecordActivity(pkt);
    alertsTriggered += res.findings.length;
  }

  return { generated: packets.length, alertsTriggered };
}

export function generateSimulatedTick(): void {
  const roll = Math.random();
  if (roll < 0.78) {
    simulateScenario('normal');
  } else if (roll < 0.85) {
    simulateScenario('high_traffic_volume');
  } else if (roll < 0.91) {
    simulateScenario('repeated_failed_attempts');
  } else if (roll < 0.96) {
    simulateScenario('unknown_device');
  } else {
    simulateScenario('abnormal_connection_pattern');
  }
}

// Seed database automatically if empty on first boot
const row = db.prepare('SELECT COUNT(*) as cnt FROM network_activities').get() as { cnt: number };
if ((row?.cnt ?? 0) === 0) {
  resetAndSeedDemoData();
}
