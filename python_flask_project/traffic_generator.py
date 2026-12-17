"""
traffic_generator.py - Generates sample simulated network traffic for demonstration
and optionally supports Scapy live packet sniffing when run with admin privileges.
"""

from datetime import datetime, timedelta, timezone
import random
import sqlite3
from typing import Dict

from database import DEFAULT_DB_PATH, DEFAULT_RULES, get_connection, init_db
from detector import evaluate_and_record_activity

KNOWN_DEVICES = [
    ("192.168.1.1", "00:1A:2B:3C:4D:01", "core-gateway.lan", "Router"),
    ("192.168.1.10", "00:1A:2B:3C:4D:10", "sec-admin-ws01", "Workstation"),
    ("192.168.1.15", "00:1A:2B:3C:4D:15", "finance-pc-04", "Workstation"),
    ("192.168.1.20", "00:1A:2B:3C:4D:20", "app-web-srv01", "Server"),
    ("192.168.1.25", "00:1A:2B:3C:4D:25", "db-primary-01", "Server"),
    ("192.168.1.30", "00:1A:2B:3C:4D:30", "lab-node-02", "Server"),
    ("192.168.1.42", "00:1A:2B:3C:4D:42", "hr-terminal-09", "Workstation"),
    ("192.168.1.50", "00:1A:2B:3C:4D:50", "office-printer-01", "IoT Sensor"),
]


def reset_and_seed_demo(db_path: str = DEFAULT_DB_PATH) -> Dict[str, int]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
            DELETE FROM security_alerts;
            DELETE FROM network_activities;
            DELETE FROM devices;
            DELETE FROM detection_rules;
            """
        )
        conn.executemany(
            """
            INSERT INTO detection_rules (
                rule_key, rule_name, description, threshold_value, unit, severity, enabled
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            DEFAULT_RULES,
        )

        now = datetime.now(timezone.utc)
        five_days_ago = (now - timedelta(days=5)).isoformat().replace("+00:00", "Z")
        for ip, mac, host, dtype in KNOWN_DEVICES:
            conn.execute(
                """
                INSERT INTO devices (ip_address, mac_address, hostname, device_type, is_known, first_seen, last_seen, status)
                VALUES (?, ?, ?, ?, 1, ?, ?, 'Active')
                """,
                (ip, mac, host, dtype, five_days_ago, five_days_ago),
            )
        conn.commit()

        # Baseline normal traffic
        for i in range(18):
            ts = (now - timedelta(minutes=90 - i * 4)).isoformat().replace("+00:00", "Z")
            evaluate_and_record_activity(
                conn,
                source_ip=random.choice(["192.168.1.10", "192.168.1.15", "192.168.1.30", "192.168.1.50"]),
                destination_ip=random.choice(["192.168.1.20", "192.168.1.25", "192.168.1.1"]),
                destination_port=random.choice([80, 443, 53]),
                protocol=random.choice(["TCP", "UDP"]),
                packet_size=random.randint(120, 1600),
                connection_status="Success",
                timestamp=ts,
            )

        # Demonstrate all 5 anomaly categories
        # 1. High connection requests (>20 in 1 min)
        for i in range(22):
            ts = (now - timedelta(minutes=15) + timedelta(seconds=i * 2)).isoformat().replace("+00:00", "Z")
            evaluate_and_record_activity(conn, "192.168.1.15", "192.168.1.20", 443, "TCP", 380, "Success", ts)

        # 2. Repeated failed connection attempts
        for i in range(6):
            ts = (now - timedelta(minutes=10) + timedelta(seconds=i * 5)).isoformat().replace("+00:00", "Z")
            evaluate_and_record_activity(conn, "192.168.1.42", "192.168.1.25", 22, "TCP", 220, "Failed", ts)

        # 3. Unknown device
        ts_unk = (now - timedelta(minutes=7)).isoformat().replace("+00:00", "Z")
        evaluate_and_record_activity(conn, "192.168.1.187", "192.168.1.25", 5432, "TCP", 980, "Blocked", ts_unk)

        # 4. Unusually high network traffic
        ts_vol = (now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        evaluate_and_record_activity(conn, "192.168.1.30", "192.168.1.1", 443, "TCP", 32400, "Success", ts_vol)

        # 5. Abnormal connection patterns (port scan)
        for idx, port in enumerate([21, 22, 23, 80, 443, 3389, 4444]):
            ts_scan = (now - timedelta(minutes=2) + timedelta(seconds=idx * 3)).isoformat().replace("+00:00", "Z")
            evaluate_and_record_activity(conn, "10.0.4.99", "192.168.1.20", port, "TCP", 180, "Blocked", ts_scan)

        acts = conn.execute("SELECT COUNT(*) FROM network_activities").fetchone()[0]
        alerts = conn.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0]
        return {"activities": acts, "alerts": alerts}
    finally:
        conn.close()


def simulate_one_tick(conn: sqlite3.Connection) -> None:
    roll = random.random()
    if roll < 0.78:
        evaluate_and_record_activity(
            conn,
            source_ip=random.choice(["192.168.1.10", "192.168.1.15", "192.168.1.30", "192.168.1.50"]),
            destination_ip=random.choice(["192.168.1.20", "192.168.1.25", "192.168.1.1"]),
            destination_port=random.choice([80, 443, 53]),
            protocol=random.choice(["TCP", "UDP", "ICMP"]),
            packet_size=random.randint(120, 1800),
            connection_status="Success",
        )
    elif roll < 0.88:
        evaluate_and_record_activity(
            conn, "192.168.1.30", "192.168.1.1", 443, "TCP", random.randint(24000, 38000), "Success"
        )
    else:
        evaluate_and_record_activity(
            conn, f"192.168.1.{random.randint(160, 235)}", "192.168.1.25", 22, "TCP", 640, "Blocked"
        )


def optional_scapy_capture(packet_count: int = 20, db_path: str = DEFAULT_DB_PATH) -> None:
    """Optional real packet sniffing using Scapy (requires root/Administrator + libpcap)."""
    try:
        from scapy.all import IP, TCP, UDP, ICMP, sniff  # type: ignore
    except ImportError as exc:
        raise RuntimeError("Scapy is not installed. Install scapy or use Simulated mode.") from exc

    conn = get_connection(db_path)

    def _on_packet(pkt) -> None:
        if IP not in pkt:
            return
        proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "ICMP" if ICMP in pkt else "TCP"
        dport = int(pkt[TCP].dport) if TCP in pkt else int(pkt[UDP].dport) if UDP in pkt else 0
        evaluate_and_record_activity(
            conn,
            source_ip=pkt[IP].src,
            destination_ip=pkt[IP].dst,
            destination_port=dport,
            protocol=proto,
            packet_size=len(pkt),
            connection_status="Success",
            traffic_source="Live Capture",
        )

    try:
        sniff(count=packet_count, prn=_on_packet, store=False)
    finally:
        conn.close()
