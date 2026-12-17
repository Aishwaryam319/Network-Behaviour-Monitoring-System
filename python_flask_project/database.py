"""
database.py - SQLite schema initialization and helper functions for
the Network Behaviour Monitoring System (Flask edition).
"""

import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "nbms_flask.db")

DEFAULT_RULES = [
    (
        "high_connection_rate",
        "High Connection Request Rate",
        "Flags an IP exceeding the request count threshold within 60 seconds (demo rule).",
        20,
        "requests / min",
        "High",
        1,
    ),
    (
        "repeated_failed_attempts",
        "Repeated Failed Connection Attempts",
        "Detects repeated Failed, Blocked, or Timeout attempts from one IP within 2 minutes.",
        5,
        "failed attempts / 2m",
        "High",
        1,
    ),
    (
        "unknown_device",
        "Unknown Device Detection",
        "Generates an alert when traffic comes from an unregistered IP address.",
        1,
        "unregistered IP",
        "Medium",
        1,
    ),
    (
        "high_traffic_volume",
        "Unusually High Network Traffic",
        "Flags large packets or high rolling 60-second byte volume from a single IP.",
        12000,
        "bytes / packet",
        "Critical",
        1,
    ),
    (
        "abnormal_connection_pattern",
        "Abnormal Connection Patterns",
        "Detects multi-port probing across distinct ports in 2 minutes or high-risk ports.",
        5,
        "distinct ports / 2m",
        "Critical",
        1,
    ),
]


def get_connection(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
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
            """
        )

        conn.executemany(
            """
            INSERT OR IGNORE INTO detection_rules (
                rule_key, rule_name, description, threshold_value, unit, severity, enabled
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            DEFAULT_RULES,
        )
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Initialized SQLite database at {DEFAULT_DB_PATH}")
