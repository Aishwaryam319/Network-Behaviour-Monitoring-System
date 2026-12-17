"""
app.py - Main Flask web server for the Network Behaviour Monitoring System.
Connects HTML/Bootstrap/Chart.js frontend with SQLite, rule-based detection,
Pandas report summaries, and CSV downloads.
"""

import io
import threading
import time
from flask import Flask, Response, jsonify, render_template, request
import pandas as pd

from database import DEFAULT_DB_PATH, get_connection, init_db
from detector import evaluate_and_record_activity
from traffic_generator import reset_and_seed_demo, simulate_one_tick

app = Flask(__name__)

_monitor_lock = threading.Lock()
_monitor_running = False
_monitor_thread = None


def _monitor_worker() -> None:
    while True:
        with _monitor_lock:
            if not _monitor_running:
                break
        conn = get_connection(DEFAULT_DB_PATH)
        try:
            simulate_one_tick(conn)
        finally:
            conn.close()
        time.sleep(2.5)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/dashboard")
def api_dashboard():
    conn = get_connection(DEFAULT_DB_PATH)
    try:
        dev = conn.execute(
            "SELECT COUNT(*) AS total, SUM(CASE WHEN is_known=0 THEN 1 ELSE 0 END) AS unknown FROM devices"
        ).fetchone()
        act = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN is_suspicious=0 THEN 1 ELSE 0 END) AS normal,
                   SUM(CASE WHEN is_suspicious=1 THEN 1 ELSE 0 END) AS suspicious
            FROM network_activities
            """
        ).fetchone()
        al = conn.execute(
            """
            SELECT SUM(CASE WHEN severity='Critical' THEN 1 ELSE 0 END) AS critical,
                   SUM(CASE WHEN status='Open' THEN 1 ELSE 0 END) AS open_alerts
            FROM security_alerts
            """
        ).fetchone()
        protocols = [
            dict(r)
            for r in conn.execute(
                "SELECT protocol, COUNT(*) AS count FROM network_activities GROUP BY protocol"
            ).fetchall()
        ]
        timeline = [
            dict(r)
            for r in conn.execute(
                """
                SELECT substr(timestamp, 1, 10) AS bucket,
                       SUM(CASE WHEN is_suspicious=0 THEN 1 ELSE 0 END) AS normal,
                       SUM(CASE WHEN is_suspicious=1 THEN 1 ELSE 0 END) AS suspicious
                FROM network_activities
                GROUP BY bucket
                ORDER BY bucket ASC
                """
            ).fetchall()
        ]
        return jsonify(
            {
                "total_devices": dev["total"] or 0,
                "unknown_devices": dev["unknown"] or 0,
                "total_activities": act["total"] or 0,
                "normal_activities": act["normal"] or 0,
                "suspicious_activities": act["suspicious"] or 0,
                "critical_alerts": al["critical"] or 0,
                "open_alerts": al["open_alerts"] or 0,
                "monitoring_active": _monitor_running,
                "traffic_mode": "Simulated",
                "protocol_breakdown": protocols,
                "timeline": timeline,
            }
        )
    finally:
        conn.close()


@app.route("/api/monitoring/start", methods=["POST"])
def api_start_monitoring():
    global _monitor_running, _monitor_thread
    with _monitor_lock:
        if not _monitor_running:
            _monitor_running = True
            _monitor_thread = threading.Thread(target=_monitor_worker, daemon=True)
            _monitor_thread.start()
    return jsonify({"monitoring_active": True})


@app.route("/api/monitoring/stop", methods=["POST"])
def api_stop_monitoring():
    global _monitor_running
    with _monitor_lock:
        _monitor_running = False
    return jsonify({"monitoring_active": False})


@app.route("/api/demo/reset", methods=["POST"])
def api_reset_demo():
    result = reset_and_seed_demo(DEFAULT_DB_PATH)
    return jsonify(result)


@app.route("/api/activities", methods=["GET", "POST"])
def api_activities():
    conn = get_connection(DEFAULT_DB_PATH)
    try:
        if request.method == "POST":
            data = request.get_json(force=True)
            outcome = evaluate_and_record_activity(
                conn,
                source_ip=data["source_ip"],
                destination_ip=data["destination_ip"],
                destination_port=int(data.get("destination_port", 443)),
                protocol=data.get("protocol", "TCP"),
                packet_size=int(data.get("packet_size", 512)),
                connection_status=data.get("connection_status", "Success"),
            )
            return jsonify(outcome), 201

        ip = request.args.get("ip", "").strip()
        protocol = request.args.get("protocol", "").strip()
        severity = request.args.get("severity", "").strip()

        conditions = []
        params = []
        if ip:
            conditions.append("(source_ip LIKE ? OR destination_ip LIKE ?)")
            params.extend([f"%{ip}%", f"%{ip}%"])
        if protocol and protocol != "ALL":
            conditions.append("protocol = ?")
            params.append(protocol)
        if severity and severity != "ALL":
            conditions.append("severity = ?")
            params.append(severity)

        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        rows = conn.execute(
            f"SELECT * FROM network_activities {where} ORDER BY timestamp DESC, id DESC LIMIT 200",
            params,
        ).fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/alerts")
def api_alerts():
    conn = get_connection(DEFAULT_DB_PATH)
    try:
        rows = conn.execute(
            "SELECT * FROM security_alerts ORDER BY detected_at DESC, id DESC LIMIT 200"
        ).fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/devices")
def api_devices():
    conn = get_connection(DEFAULT_DB_PATH)
    try:
        rows = conn.execute("SELECT * FROM devices ORDER BY is_known ASC, last_seen DESC").fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/rules", methods=["GET"])
def api_rules():
    conn = get_connection(DEFAULT_DB_PATH)
    try:
        rows = conn.execute("SELECT * FROM detection_rules ORDER BY id ASC").fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/reports/daily")
def api_reports_daily():
    conn = get_connection(DEFAULT_DB_PATH)
    try:
        df = pd.read_sql_query("SELECT timestamp, packet_size, is_suspicious FROM network_activities", conn)
        if df.empty:
            return jsonify([])
        df["day"] = df["timestamp"].str.slice(0, 10)
        grouped = (
            df.groupby("day", as_index=False)
            .agg(
                total_activities=("is_suspicious", "count"),
                suspicious_activities=("is_suspicious", "sum"),
                total_bytes=("packet_size", "sum"),
            )
            .sort_values("day", ascending=False)
        )
        grouped["normal_activities"] = grouped["total_activities"] - grouped["suspicious_activities"]
        return jsonify(grouped.to_dict(orient="records"))
    finally:
        conn.close()


@app.route("/api/reports/export.csv")
def api_export_csv():
    conn = get_connection(DEFAULT_DB_PATH)
    try:
        df = pd.read_sql_query(
            "SELECT id, timestamp, source_ip, destination_ip, destination_port, protocol, packet_size, connection_status, is_suspicious, severity, anomaly_reason, traffic_source FROM network_activities ORDER BY timestamp DESC",
            conn,
        )
        csv_buffer = io.StringIO()
        df.to_csv(csv_buffer, index=False)
        return Response(
            csv_buffer.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=network-behaviour-report.csv"},
        )
    finally:
        conn.close()


if __name__ == "__main__":
    init_db(DEFAULT_DB_PATH)
    conn = get_connection(DEFAULT_DB_PATH)
    count = conn.execute("SELECT COUNT(*) FROM network_activities").fetchone()[0]
    conn.close()
    if count == 0:
        reset_and_seed_demo(DEFAULT_DB_PATH)
    app.run(host="0.0.0.0", port=5000, debug=True)
