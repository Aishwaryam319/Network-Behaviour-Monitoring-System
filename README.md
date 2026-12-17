# Network Behaviour Monitoring System (NetGuard NBMS)

A beginner-friendly, full-stack web application for monitoring network activity, detecting suspicious behaviour using configurable rule-based analysis, generating security alerts, inspecting historical traffic in SQLite, and exporting CSV reports.

> **Important Note on Traffic & Rules:** By default, this project runs in **Simulated Traffic Mode** so it works safely on any computer without requiring root/administrator packet-sniffing privileges. All detection thresholds (such as `> 20 connections/minute`) are demonstration rules for educational purposes, not universal enterprise security standards.

---

## Project Folder Structure

### 1. Live Web Application (Node.js + Express + SQLite + React + Chart.js)
- `server.ts` — Express server, REST API endpoints (`/api/*`), simulation loop, and CSV report generator.
- `server/db.ts` — SQLite schema (`devices`, `network_activities`, `security_alerts`, `detection_rules`) powered by Node's built-in `node:sqlite`.
- `server/detector.ts` — Five configurable rule-based anomaly checks.
- `server/simulator.ts` — Sample network traffic generator and 5-scenario demo seeder.
- `src/App.tsx` & `src/components/*` — Dark navy & blue cybersecurity dashboard with Chart.js visualizations.

### 2. Companion Python Flask Deliverable (`/python_flask_project`)
- `python_flask_project/app.py` — Flask web server, REST endpoints, Pandas daily aggregations, and CSV export.
- `python_flask_project/database.py` — SQLite schema creation and initialization script (`nbms_flask.db`).
- `python_flask_project/detector.py` — Python implementation of all five rule-based anomaly detectors.
- `python_flask_project/traffic_generator.py` — Sample traffic generator + optional Scapy live packet sniffer.
- `python_flask_project/templates/index.html` — Bootstrap 5 + Chart.js dashboard frontend.
- `python_flask_project/static/css/style.css` — Dark navy & blue stylesheet.
- `python_flask_project/static/js/dashboard.js` — Client-side polling, filtering, and Chart.js rendering.
- `python_flask_project/tests/test_detection.py` — Automated unit tests for normal and all 5 suspicious traffic patterns.

---

## Running the Companion Python Flask Version Locally

```bash
cd python_flask_project
python3 -m venv venv
source venv/bin/activate      # On Windows: venv\Scripts\activate
pip install -r requirements.txt
python3 database.py
python3 app.py
```

Then open **http://127.0.0.1:5000** in your browser.

---

## Running Automated Detection Tests

```bash
python3 -m unittest discover -s python_flask_project/tests -v
```

### Included Test Cases
1. **Normal Baseline Traffic**: Trusted IP `192.168.1.10` sending normal HTTPS packets (`640 B`, `Success`) produces `Normal` severity and zero alerts.
2. **High Connection Request Rate**: Sending 22 requests within 60 seconds triggers `High Connection Rate`.
3. **Repeated Failed Connection Attempts**: Sending 5 failed SSH attempts within 2 minutes triggers `Repeated Failed Logins`.
4. **Unknown Device Detection**: Packet from unregistered `192.168.1.222` auto-registers the device as `Unknown` and raises an `Unknown Device` alert.
5. **High Traffic Volume**: Packet of `25,000 bytes` exceeds the `12,000 byte` threshold and triggers `High Traffic Volume`.
6. **Abnormal Connection Pattern**: Probing 5 distinct ports (`21, 22, 23, 80, 443`) in rapid succession triggers `Abnormal Connection Pattern`.
