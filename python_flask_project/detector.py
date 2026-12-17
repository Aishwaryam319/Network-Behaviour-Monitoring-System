"""
detector.py - Rule-based anomaly detection engine for the
Network Behaviour Monitoring System.

Note: Thresholds are configurable demonstration rules for learning and testing,
not universal production security standards.
"""

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
import sqlite3

HIGH_RISK_PORTS = {23, 135, 445, 3389, 4444, 5900, 31337}
SEVERITY_RANK = {"Normal": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _higher_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def _pseudo_mac(ip: str) -> str:
    parts = [int(p) if p.isdigit() else 0 for p in ip.split(".")]
    while len(parts) < 4:
        parts.append(0)
    return "02:4A:" + ":".join(f"{p % 256:02X}" for p in parts[:4])


def evaluate_and_record_activity(
    conn: sqlite3.Connection,
    source_ip: str,
    destination_ip: str,
    destination_port: int,
    protocol: str,
    packet_size: int,
    connection_status: str,
    timestamp: Optional[str] = None,
    traffic_source: str = "Simulated",
) -> Dict:
    if timestamp is None:
        dt = datetime.now(timezone.utc)
        timestamp = dt.isoformat().replace("+00:00", "Z")
    else:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))

    one_min_ago = (dt - timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
    two_min_ago = (dt - timedelta(seconds=120)).isoformat().replace("+00:00", "Z")
    thirty_sec_ago = (dt - timedelta(seconds=30)).isoformat().replace("+00:00", "Z")

    rules_rows = conn.execute("SELECT * FROM detection_rules").fetchall()
    rules = {row["rule_key"]: dict(row) for row in rules_rows}

    findings: List[Dict[str, str]] = []
    max_severity = "Normal"

    # 1. Unknown Device Detection
    device = conn.execute(
        "SELECT id, is_known, status FROM devices WHERE ip_address = ?",
        (source_ip,),
    ).fetchone()

    if device is None:
        conn.execute(
            """
            INSERT INTO devices (
                ip_address, mac_address, hostname, device_type, is_known, first_seen, last_seen, status
            ) VALUES (?, ?, ?, 'Unknown', 0, ?, ?, 'Flagged')
            """,
            (
                source_ip,
                _pseudo_mac(source_ip),
                f"unregistered-{source_ip.replace('.', '-')}",
                timestamp,
                timestamp,
            ),
        )
    else:
        conn.execute(
            "UPDATE devices SET last_seen = ? WHERE id = ?",
            (timestamp, device["id"]),
        )

    unknown_rule = rules.get("unknown_device")
    if unknown_rule and unknown_rule["enabled"] and (device is None or device["is_known"] == 0):
        sev = unknown_rule["severity"]
        findings.append(
            {
                "alert_type": "Unknown Device",
                "severity": sev,
                "description": f"Unregistered device {source_ip} sent {protocol} traffic to {destination_ip}:{destination_port}.",
            }
        )
        max_severity = _higher_severity(max_severity, sev)

    # 2. High Connection Rate (> threshold requests within 1 minute)
    rate_rule = rules.get("high_connection_rate")
    if rate_rule and rate_rule["enabled"]:
        cnt = conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM network_activities
            WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?
            """,
            (source_ip, one_min_ago, timestamp),
        ).fetchone()["cnt"]
        total_in_window = cnt + 1
        if total_in_window > rate_rule["threshold_value"]:
            sev = "Critical" if total_in_window > rate_rule["threshold_value"] * 1.5 else rate_rule["severity"]
            findings.append(
                {
                    "alert_type": "High Connection Rate",
                    "severity": sev,
                    "description": f"Source {source_ip} made {total_in_window} connection requests in 60s (threshold: {rate_rule['threshold_value']}).",
                }
            )
            max_severity = _higher_severity(max_severity, sev)

    # 3. Repeated Failed Connection Attempts
    failed_rule = rules.get("repeated_failed_attempts")
    if failed_rule and failed_rule["enabled"] and connection_status in ("Failed", "Blocked", "Timeout"):
        fails = conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM network_activities
            WHERE source_ip = ?
              AND connection_status IN ('Failed', 'Blocked', 'Timeout')
              AND timestamp >= ? AND timestamp <= ?
            """,
            (source_ip, two_min_ago, timestamp),
        ).fetchone()["cnt"]
        total_fails = fails + 1
        if total_fails >= failed_rule["threshold_value"]:
            sev = "Critical" if total_fails >= failed_rule["threshold_value"] + 3 else failed_rule["severity"]
            findings.append(
                {
                    "alert_type": "Repeated Failed Logins",
                    "severity": sev,
                    "description": f"Source {source_ip} recorded {total_fails} failed/blocked attempts in 2 minutes.",
                }
            )
            max_severity = _higher_severity(max_severity, sev)

    # 4. Unusually High Network Traffic Volume
    volume_rule = rules.get("high_traffic_volume")
    if volume_rule and volume_rule["enabled"]:
        rolling_bytes = conn.execute(
            """
            SELECT COALESCE(SUM(packet_size), 0) AS total FROM network_activities
            WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?
            """,
            (source_ip, one_min_ago, timestamp),
        ).fetchone()["total"]
        total_bytes = rolling_bytes + packet_size
        threshold = volume_rule["threshold_value"]
        if packet_size > threshold or total_bytes > threshold * 5:
            sev = "Critical" if packet_size > threshold * 1.8 else "High"
            findings.append(
                {
                    "alert_type": "High Traffic Volume",
                    "severity": sev,
                    "description": f"Unusually large traffic from {source_ip}: {packet_size} bytes (60s total: {total_bytes} bytes).",
                }
            )
            max_severity = _higher_severity(max_severity, sev)

    # 5. Abnormal Connection Patterns (Port scanning or high-risk ports)
    pattern_rule = rules.get("abnormal_connection_pattern")
    if pattern_rule and pattern_rule["enabled"]:
        port_rows = conn.execute(
            """
            SELECT DISTINCT destination_port FROM network_activities
            WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?
            """,
            (source_ip, two_min_ago, timestamp),
        ).fetchall()
        distinct_ports = {r["destination_port"] for r in port_rows}
        distinct_ports.add(destination_port)

        if len(distinct_ports) >= pattern_rule["threshold_value"]:
            sev = pattern_rule["severity"]
            findings.append(
                {
                    "alert_type": "Abnormal Connection Pattern",
                    "severity": sev,
                    "description": f"Possible port scan from {source_ip}: probed {len(distinct_ports)} distinct ports in 2 minutes.",
                }
            )
            max_severity = _higher_severity(max_severity, sev)
        elif destination_port in HIGH_RISK_PORTS and connection_status != "Success":
            sev = "High" if destination_port in (4444, 31337) else "Medium"
            findings.append(
                {
                    "alert_type": "Abnormal Connection Pattern",
                    "severity": sev,
                    "description": f"Suspicious attempt from {source_ip} to sensitive port {destination_port}.",
                }
            )
            max_severity = _higher_severity(max_severity, sev)

    is_suspicious = 1 if findings else 0
    anomaly_reason = ", ".join(f["alert_type"] for f in findings) if findings else None

    cur = conn.execute(
        """
        INSERT INTO network_activities (
            source_ip, destination_ip, destination_port, protocol, packet_size,
            timestamp, connection_status, is_suspicious, severity, anomaly_reason, traffic_source
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            source_ip,
            destination_ip,
            destination_port,
            protocol,
            packet_size,
            timestamp,
            connection_status,
            is_suspicious,
            max_severity,
            anomaly_reason,
            traffic_source,
        ),
    )
    activity_id = cur.lastrowid

    for finding in findings:
        recent = conn.execute(
            """
            SELECT id FROM security_alerts
            WHERE source_ip = ? AND alert_type = ? AND detected_at >= ?
            LIMIT 1
            """,
            (source_ip, finding["alert_type"], thirty_sec_ago),
        ).fetchone()
        if not recent:
            conn.execute(
                """
                INSERT INTO security_alerts (
                    activity_id, source_ip, alert_type, severity, description, detected_at, status, traffic_source
                ) VALUES (?, ?, ?, ?, ?, ?, 'Open', ?)
                """,
                (
                    activity_id,
                    source_ip,
                    finding["alert_type"],
                    finding["severity"],
                    finding["description"],
                    timestamp,
                    traffic_source,
                ),
            )

    conn.commit()
    return {
        "activity_id": activity_id,
        "is_suspicious": bool(is_suspicious),
        "severity": max_severity,
        "findings": findings,
    }
