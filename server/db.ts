import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const DATA_DIR = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'nbms.db');
export const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT UNIQUE NOT NULL,
    mac_address TEXT NOT NULL,
    hostname TEXT NOT NULL,
    device_type TEXT NOT NULL,
    is_known INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Active'
  );

  CREATE TABLE IF NOT EXISTS network_activities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    destination_port INTEGER NOT NULL DEFAULT 443,
    protocol TEXT NOT NULL,
    packet_size INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    connection_status TEXT NOT NULL,
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'Normal',
    anomaly_reason TEXT,
    traffic_source TEXT NOT NULL DEFAULT 'Simulated'
  );

  CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    activity_id INTEGER REFERENCES network_activities(id) ON DELETE SET NULL,
    source_ip TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    traffic_source TEXT NOT NULL DEFAULT 'Simulated'
  );

  CREATE TABLE IF NOT EXISTS detection_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT UNIQUE NOT NULL,
    rule_name TEXT NOT NULL,
    description TEXT NOT NULL,
    threshold_value INTEGER NOT NULL,
    unit TEXT NOT NULL,
    severity TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
  );

  CREATE INDEX IF NOT EXISTS idx_activities_timestamp ON network_activities(timestamp);
  CREATE INDEX IF NOT EXISTS idx_activities_source_ip ON network_activities(source_ip);
  CREATE INDEX IF NOT EXISTS idx_activities_protocol ON network_activities(protocol);
  CREATE INDEX IF NOT EXISTS idx_activities_severity ON network_activities(severity);
  CREATE INDEX IF NOT EXISTS idx_alerts_detected_at ON security_alerts(detected_at);
  CREATE INDEX IF NOT EXISTS idx_alerts_severity ON security_alerts(severity);
`);

export interface DefaultRule {
  rule_key: string;
  rule_name: string;
  description: string;
  threshold_value: number;
  unit: string;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  enabled: number;
}

export const DEFAULT_RULES: DefaultRule[] = [
  {
    rule_key: 'high_connection_rate',
    rule_name: 'High Connection Request Rate',
    description:
      'Flags an IP address exceeding the configured number of connection requests within a 60-second rolling window (demonstration threshold).',
    threshold_value: 20,
    unit: 'requests / min',
    severity: 'High',
    enabled: 1,
  },
  {
    rule_key: 'repeated_failed_attempts',
    rule_name: 'Repeated Failed Connection Attempts',
    description:
      'Detects repeated Failed, Blocked, or Timeout connection attempts from the same source IP within 2 minutes.',
    threshold_value: 5,
    unit: 'failed attempts / 2m',
    severity: 'High',
    enabled: 1,
  },
  {
    rule_key: 'unknown_device',
    rule_name: 'Unknown Device Detection',
    description:
      'Generates an alert when traffic originates from an IP address not listed in the authorized device inventory.',
    threshold_value: 1,
    unit: 'unregistered IP',
    severity: 'Medium',
    enabled: 1,
  },
  {
    rule_key: 'high_traffic_volume',
    rule_name: 'Unusually High Network Traffic',
    description:
      'Flags single packets larger than the byte threshold or excessive cumulative byte volume from one IP in 60 seconds.',
    threshold_value: 12000,
    unit: 'bytes / packet',
    severity: 'Critical',
    enabled: 1,
  },
  {
    rule_key: 'abnormal_connection_pattern',
    rule_name: 'Abnormal Connection Patterns',
    description:
      'Detects multi-port probing across distinct ports in 2 minutes or connections to high-risk ports (23, 3389, 4444, 31337).',
    threshold_value: 5,
    unit: 'distinct ports / 2m',
    severity: 'Critical',
    enabled: 1,
  },
];

export function ensureDefaultRules(): void {
  const stmt = db.prepare(`
    INSERT OR IGNORE INTO detection_rules (
      rule_key, rule_name, description, threshold_value, unit, severity, enabled
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  for (const rule of DEFAULT_RULES) {
    stmt.run(
      rule.rule_key,
      rule.rule_name,
      rule.description,
      rule.threshold_value,
      rule.unit,
      rule.severity,
      rule.enabled
    );
  }
}

ensureDefaultRules();
