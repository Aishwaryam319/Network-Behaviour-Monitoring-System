export type Protocol = 'TCP' | 'UDP' | 'ICMP';
export type ConnectionStatus = 'Success' | 'Failed' | 'Blocked' | 'Timeout';
export type Severity = 'Normal' | 'Low' | 'Medium' | 'High' | 'Critical';
export type AlertSeverity = 'Low' | 'Medium' | 'High' | 'Critical';
export type AlertStatus = 'Open' | 'Acknowledged' | 'Resolved';

export interface Device {
  id: number;
  ip_address: string;
  mac_address: string;
  hostname: string;
  device_type: string;
  is_known: number;
  first_seen: string;
  last_seen: string;
  status: 'Active' | 'Flagged' | 'Quarantined';
  activity_count?: number;
  alert_count?: number;
}

export interface NetworkActivity {
  id: number;
  source_ip: string;
  destination_ip: string;
  destination_port: number;
  protocol: Protocol;
  packet_size: number;
  timestamp: string;
  connection_status: ConnectionStatus;
  is_suspicious: number;
  severity: Severity;
  anomaly_reason: string | null;
  traffic_source: 'Simulated' | 'Live Capture';
}

export interface SecurityAlert {
  id: number;
  activity_id: number | null;
  source_ip: string;
  alert_type: string;
  severity: AlertSeverity;
  description: string;
  detected_at: string;
  status: AlertStatus;
  traffic_source: 'Simulated' | 'Live Capture';
}

export interface DetectionRule {
  id: number;
  rule_key: string;
  rule_name: string;
  description: string;
  threshold_value: number;
  unit: string;
  severity: AlertSeverity;
  enabled: number;
}

export interface DashboardSummary {
  total_devices: number;
  unknown_devices: number;
  total_activities: number;
  normal_activities: number;
  suspicious_activities: number;
  critical_alerts: number;
  open_alerts: number;
  monitoring_active: boolean;
  traffic_mode: 'Simulated';
  protocol_breakdown: Array<{ protocol: string; count: number }>;
  timeline: Array<{
    bucket: string;
    normal: number;
    suspicious: number;
  }>;
  severity_breakdown: Array<{ severity: string; count: number }>;
}

export interface DailyReportRow {
  day: string;
  total_activities: number;
  normal_activities: number;
  suspicious_activities: number;
  total_bytes: number;
  alert_count: number;
}
