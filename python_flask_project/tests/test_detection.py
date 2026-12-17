"""
test_detection.py - Unit tests covering normal traffic and all 5 rule-based
anomaly detection scenarios using an isolated temporary SQLite database.
"""

from datetime import datetime, timedelta, timezone
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import get_connection, init_db  # noqa: E402
from detector import evaluate_and_record_activity  # noqa: E402


class TestNetworkBehaviourDetection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        init_db(self.tmp.name)
        self.conn = get_connection(self.tmp.name)
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        self.conn.execute(
            """
            INSERT INTO devices (ip_address, mac_address, hostname, device_type, is_known, first_seen, last_seen, status)
            VALUES ('192.168.1.10', '00:11:22:33:44:55', 'trusted-ws', 'Workstation', 1, ?, ?, 'Active')
            """,
            (now, now),
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        if os.path.exists(self.tmp.name):
            os.unlink(self.tmp.name)

    def test_normal_traffic_does_not_alert(self):
        res = evaluate_and_record_activity(
            self.conn, "192.168.1.10", "192.168.1.20", 443, "TCP", 640, "Success"
        )
        self.assertFalse(res["is_suspicious"])
        self.assertEqual(res["severity"], "Normal")
        self.assertEqual(len(res["findings"]), 0)

    def test_high_connection_rate(self):
        base = datetime.now(timezone.utc)
        last = None
        for i in range(22):
            ts = (base + timedelta(seconds=i)).isoformat().replace("+00:00", "Z")
            last = evaluate_and_record_activity(
                self.conn, "192.168.1.10", "192.168.1.20", 443, "TCP", 300, "Success", ts
            )
        self.assertTrue(last["is_suspicious"])
        self.assertTrue(any(f["alert_type"] == "High Connection Rate" for f in last["findings"]))

    def test_repeated_failed_attempts(self):
        base = datetime.now(timezone.utc)
        last = None
        for i in range(5):
            ts = (base + timedelta(seconds=i * 3)).isoformat().replace("+00:00", "Z")
            last = evaluate_and_record_activity(
                self.conn, "192.168.1.10", "192.168.1.25", 22, "TCP", 200, "Failed", ts
            )
        self.assertTrue(last["is_suspicious"])
        self.assertTrue(any(f["alert_type"] == "Repeated Failed Logins" for f in last["findings"]))

    def test_unknown_device_detection(self):
        res = evaluate_and_record_activity(
            self.conn, "192.168.1.222", "192.168.1.25", 443, "TCP", 512, "Success"
        )
        self.assertTrue(res["is_suspicious"])
        self.assertTrue(any(f["alert_type"] == "Unknown Device" for f in res["findings"]))

    def test_high_traffic_volume(self):
        res = evaluate_and_record_activity(
            self.conn, "192.168.1.10", "192.168.1.1", 443, "TCP", 25000, "Success"
        )
        self.assertTrue(res["is_suspicious"])
        self.assertTrue(any(f["alert_type"] == "High Traffic Volume" for f in res["findings"]))

    def test_abnormal_connection_pattern_port_scan(self):
        base = datetime.now(timezone.utc)
        last = None
        for idx, port in enumerate([21, 22, 23, 80, 443]):
            ts = (base + timedelta(seconds=idx * 2)).isoformat().replace("+00:00", "Z")
            last = evaluate_and_record_activity(
                self.conn, "192.168.1.10", "192.168.1.20", port, "TCP", 180, "Blocked", ts
            )
        self.assertTrue(last["is_suspicious"])
        self.assertTrue(
            any(f["alert_type"] == "Abnormal Connection Pattern" for f in last["findings"])
        )


if __name__ == "__main__":
    unittest.main()
