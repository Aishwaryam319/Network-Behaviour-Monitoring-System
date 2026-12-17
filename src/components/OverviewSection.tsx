import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Monitor,
  Play,
  ShieldAlert,
} from 'lucide-react';
import type {
  DashboardSummary,
  NetworkActivity,
  SecurityAlert,
} from '../types/monitoring.ts';
import { ActivityTimelineChart, ProtocolChart } from './TrafficCharts.tsx';

interface OverviewSectionProps {
  summary: DashboardSummary;
  recentActivities: NetworkActivity[];
  recentAlerts: SecurityAlert[];
  onSimulate: (
    scenario:
      | 'normal'
      | 'high_connection_rate'
      | 'repeated_failed_attempts'
      | 'unknown_device'
      | 'high_traffic_volume'
      | 'abnormal_connection_pattern'
  ) => Promise<void>;
  onAlertStatusChange: (id: number, status: 'Acknowledged' | 'Resolved') => Promise<void>;
  onNavigate: (tab: 'traffic' | 'alerts' | 'devices' | 'history' | 'reports') => void;
  busyAction: string | null;
}

export function severityTextClass(severity: string): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-400';
    case 'High':
      return 'text-orange-400';
    case 'Medium':
      return 'text-amber-400';
    case 'Low':
      return 'text-sky-400';
    default:
      return 'text-emerald-400';
  }
}

export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function OverviewSection({
  summary,
  recentActivities,
  recentAlerts,
  onSimulate,
  onAlertStatusChange,
  onNavigate,
  busyAction,
}: OverviewSectionProps) {
  const kpis = [
    {
      label: 'Devices Monitored',
      value: summary.total_devices,
      detail: `${summary.unknown_devices} unregistered`,
      tone: 'text-slate-100',
      icon: Monitor,
    },
    {
      label: 'Total Network Activities',
      value: summary.total_activities,
      detail: 'Stored in SQLite',
      tone: 'text-blue-400',
      icon: Activity,
    },
    {
      label: 'Normal Activities',
      value: summary.normal_activities,
      detail: 'Within rule thresholds',
      tone: 'text-emerald-400',
      icon: CheckCircle2,
    },
    {
      label: 'Suspicious Activities',
      value: summary.suspicious_activities,
      detail: 'Flagged by rule engine',
      tone: 'text-amber-400',
      icon: AlertTriangle,
    },
    {
      label: 'Critical Security Alerts',
      value: summary.critical_alerts,
      detail: `${summary.open_alerts} open alerts total`,
      tone: 'text-red-400',
      icon: ShieldAlert,
    },
  ];

  const scenarios = [
    { id: 'normal' as const, label: 'Normal Traffic' },
    { id: 'high_connection_rate' as const, label: 'High Request Burst (>20/min)' },
    { id: 'repeated_failed_attempts' as const, label: 'Failed Logins' },
    { id: 'unknown_device' as const, label: 'Unknown Device' },
    { id: 'high_traffic_volume' as const, label: 'High Traffic Spike' },
    { id: 'abnormal_connection_pattern' as const, label: 'Port Scan Pattern' },
  ];

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <section aria-label="Network monitoring summary statistics">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
          {kpis.map((item) => {
            const Icon = item.icon;
            return (
              <div
                key={item.label}
                className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5"
              >
                <div className="flex items-center justify-between gap-2 text-xs font-medium text-slate-400">
                  <span>{item.label}</span>
                  <Icon className={`h-4 w-4 shrink-0 ${item.tone}`} aria-hidden="true" />
                </div>
                <div className={`mt-2.5 font-mono text-2xl font-semibold tabular-nums ${item.tone}`}>
                  {item.value.toLocaleString()}
                </div>
                <p className="mt-1 text-xs text-slate-400">{item.detail}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Simulation Trigger Toolbar */}
      <section className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Simulated Behaviour Test Triggers
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Generate simulated packets to test each rule-based anomaly detector. All records are tagged as Simulated traffic.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {scenarios.map((sc) => (
              <button
                key={sc.id}
                type="button"
                disabled={busyAction !== null}
                onClick={() => onSimulate(sc.id)}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#243E6B] bg-[#0F1F3D] px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-blue-500/60 hover:bg-[#152A52] hover:text-white disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Play className="h-3 w-3 text-blue-400" aria-hidden="true" />
                <span>{sc.label}</span>
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Charts Row */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Daily Network Activity Trend
              </h2>
              <p className="text-xs text-slate-400">
                Normal connections vs. suspicious behaviour detections by day
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('reports')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              View full report
            </button>
          </div>
          {summary.timeline.length > 0 ? (
            <ActivityTimelineChart data={summary.timeline} />
          ) : (
            <div className="flex h-64 items-center justify-center text-sm text-slate-400">
              No activity records yet. Start monitoring or trigger simulated traffic.
            </div>
          )}
        </div>

        <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-slate-100">
              Protocol Distribution
            </h2>
            <p className="text-xs text-slate-400">
              Share of monitored TCP, UDP, and ICMP traffic
            </p>
          </div>
          {summary.protocol_breakdown.length > 0 ? (
            <ProtocolChart data={summary.protocol_breakdown} />
          ) : (
            <div className="flex h-64 items-center justify-center text-sm text-slate-400">
              No protocol telemetry recorded yet.
            </div>
          )}
        </div>
      </section>

      {/* Recent Security Alerts + Recent Network Traffic */}
      <section className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* Security Alerts Table */}
        <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
          <div className="mb-4 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Recent Security Alerts
              </h2>
              <p className="text-xs text-slate-400">
                Latest rule-based detections stored in SQLite
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('alerts')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              All alerts
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1A2D4F] text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Source IP</th>
                  <th className="py-2.5 pr-3 font-medium">Suspicious Activity</th>
                  <th className="py-2.5 pr-3 font-medium">Severity</th>
                  <th className="py-2.5 pr-3 font-medium">Detected</th>
                  <th className="py-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132342]">
                {recentAlerts.slice(0, 6).map((alert) => (
                  <tr key={alert.id} className="hover:bg-[#0F1F3D]/70">
                    <td className="py-2.5 pr-3 font-mono text-slate-200 tabular-nums">
                      {alert.source_ip}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-200">{alert.alert_type}</td>
                    <td className={`py-2.5 pr-3 font-medium ${severityTextClass(alert.severity)}`}>
                      {alert.severity}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400 tabular-nums">
                      {formatDateTime(alert.detected_at)}
                    </td>
                    <td className="py-2.5 text-right">
                      {alert.status === 'Open' ? (
                        <button
                          type="button"
                          onClick={() => onAlertStatusChange(alert.id, 'Acknowledged')}
                          className="text-xs font-medium text-blue-400 hover:text-blue-300 cursor-pointer"
                        >
                          Acknowledge
                        </button>
                      ) : (
                        <span className="text-slate-400">{alert.status}</span>
                      )}
                    </td>
                  </tr>
                ))}
                {recentAlerts.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-400">
                      No security alerts recorded.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Traffic Table */}
        <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
          <div className="mb-4 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Latest Network Traffic
              </h2>
              <p className="text-xs text-slate-400">
                Most recent monitored packet records
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('traffic')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              Inspect live feed
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1A2D4F] text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Source IP</th>
                  <th className="py-2.5 pr-3 font-medium">Destination</th>
                  <th className="py-2.5 pr-3 font-medium">Protocol</th>
                  <th className="py-2.5 pr-3 text-right font-medium">Bytes</th>
                  <th className="py-2.5 pl-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132342]">
                {recentActivities.slice(0, 6).map((act) => (
                  <tr key={act.id} className="hover:bg-[#0F1F3D]/70">
                    <td className="py-2.5 pr-3 font-mono text-slate-200 tabular-nums">
                      {act.source_ip}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300 tabular-nums">
                      {act.destination_ip}:{act.destination_port}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{act.protocol}</td>
                    <td className="py-2.5 pr-3 text-right font-mono text-slate-300 tabular-nums">
                      {act.packet_size.toLocaleString()}
                    </td>
                    <td className="py-2.5 pl-3">
                      <span
                        className={
                          act.is_suspicious
                            ? severityTextClass(act.severity)
                            : 'text-emerald-400'
                        }
                      >
                        {act.connection_status} · {act.severity}
                      </span>
                    </td>
                  </tr>
                ))}
                {recentActivities.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-400">
                      No network traffic recorded.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
}
