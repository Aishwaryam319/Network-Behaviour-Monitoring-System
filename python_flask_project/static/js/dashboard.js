let timelineChart = null;
let protocolChart = null;
let timer = null;

async function refreshDashboard() {
  const ip = document.getElementById("filterIp").value.trim();
  const proto = document.getElementById("filterProto").value;

  const [sumRes, actRes, alRes] = await Promise.all([
    fetch("/api/dashboard"),
    fetch(`/api/activities?ip=${encodeURIComponent(ip)}&protocol=${encodeURIComponent(proto)}`),
    fetch("/api/alerts"),
  ]);

  const summary = await sumRes.json();
  const activities = await actRes.json();
  const alerts = await alRes.json();

  document.getElementById("statDevices").textContent = summary.total_devices;
  document.getElementById("statTotal").textContent = summary.total_activities;
  document.getElementById("statNormal").textContent = summary.normal_activities;
  document.getElementById("statSuspicious").textContent = summary.suspicious_activities;
  document.getElementById("statCritical").textContent = summary.critical_alerts;

  renderCharts(summary);
  renderAlerts(alerts);
  renderActivities(activities);
}

function renderCharts(summary) {
  const tCtx = document.getElementById("timelineChart").getContext("2d");
  if (timelineChart) timelineChart.destroy();
  timelineChart = new Chart(tCtx, {
    type: "bar",
    data: {
      labels: summary.timeline.map((x) => x.bucket),
      datasets: [
        { label: "Normal", data: summary.timeline.map((x) => x.normal), backgroundColor: "#10B981" },
        { label: "Suspicious", data: summary.timeline.map((x) => x.suspicious), backgroundColor: "#F97316" },
      ],
    },
  });

  const pCtx = document.getElementById("protocolChart").getContext("2d");
  if (protocolChart) protocolChart.destroy();
  protocolChart = new Chart(pCtx, {
    type: "doughnut",
    data: {
      labels: summary.protocol_breakdown.map((x) => x.protocol),
      datasets: [
        {
          data: summary.protocol_breakdown.map((x) => x.count),
          backgroundColor: ["#3B82F6", "#0EA5E9", "#F59E0B"],
        },
      ],
    },
  });
}

function renderAlerts(alerts) {
  const body = document.getElementById("alertsBody");
  body.innerHTML = alerts
    .slice(0, 15)
    .map(
      (a) =>
        `<tr><td>${a.detected_at}</td><td>${a.source_ip}</td><td>${a.alert_type}</td><td>${a.severity}</td><td>${a.description}</td></tr>`
    )
    .join("");
}

function renderActivities(rows) {
  const body = document.getElementById("activitiesBody");
  body.innerHTML = rows
    .slice(0, 30)
    .map(
      (r) =>
        `<tr><td>${r.timestamp}</td><td>${r.source_ip}</td><td>${r.destination_ip}:${r.destination_port}</td><td>${r.protocol}</td><td>${r.packet_size} B</td><td>${r.connection_status}</td><td>${r.severity}</td></tr>`
    )
    .join("");
}

document.getElementById("btnStart").addEventListener("click", async () => {
  await fetch("/api/monitoring/start", { method: "POST" });
  if (!timer) timer = setInterval(refreshDashboard, 2500);
  refreshDashboard();
});

document.getElementById("btnStop").addEventListener("click", async () => {
  await fetch("/api/monitoring/stop", { method: "POST" });
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
  refreshDashboard();
});

document.getElementById("btnReset").addEventListener("click", async () => {
  await fetch("/api/demo/reset", { method: "POST" });
  refreshDashboard();
});

document.getElementById("filterIp").addEventListener("input", refreshDashboard);
document.getElementById("filterProto").addEventListener("change", refreshDashboard);

refreshDashboard();
