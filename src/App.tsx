import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  FileBarChart2,
  History,
  LayoutDashboard,
  Menu,
  Monitor,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
  Square,
  X,
} from 'lucide-react';
import { AlertsSection } from './components/AlertsSection.tsx';
import { DevicesSection } from './components/DevicesSection.tsx';
import { HistorySection } from './components/HistorySection.tsx';
import { OverviewSection } from './components/OverviewSection.tsx';
import { ReportsRulesSection } from './components/ReportsRulesSection.tsx';
import { TrafficSection } from './components/TrafficSection.tsx';
import type {
  AlertSeverity,
  AlertStatus,
  ConnectionStatus,
  DailyReportRow,
  DashboardSummary,
  DetectionRule,
  Device,
  NetworkActivity,
  Protocol,
  SecurityAlert,
} from './types/monitoring.ts';

type NavTab = 'overview' | 'traffic' | 'alerts' | 'devices' | 'history' | 'reports';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'traffic', label: 'Network Traffic', icon: Activity },
  { id: 'alerts', label: 'Security Alerts', icon: ShieldAlert },
  { id: 'devices', label: 'Devices', icon: Monitor },
  { id: 'history', label: 'Activity History', icon: History },
  { id: 'reports', label: 'Reports & Rules', icon: FileBarChart2 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [activities, setActivities] = useState<NetworkActivity[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [dailyReports, setDailyReports] = useState<DailyReportRow[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [refreshNonce, setRefreshNonce] = useState(0);

  const loadAll = useCallback(async () => {
    try {
      const [sumRes, actRes, alRes, devRes, rulRes, repRes] = await Promise.all([
        fetch('/api/dashboard'),
        fetch('/api/activities?limit=60'),
        fetch('/api/alerts'),
        fetch('/api/devices'),
        fetch('/api/rules'),
        fetch('/api/reports/daily'),
      ]);

      if (!sumRes.ok || !actRes.ok || !alRes.ok || !devRes.ok || !rulRes.ok || !repRes.ok) {
        throw new Error('Failed to fetch monitoring data from server.');
      }

      const [sumJson, actJson, alJson, devJson, rulJson, repJson] = await Promise.all([
        sumRes.json(),
        actRes.json(),
        alRes.json(),
        devRes.json(),
        rulRes.json(),
        repRes.json(),
      ]);

      setSummary(sumJson);
      setActivities(actJson);
      setAlerts(alJson);
      setDevices(devJson);
      setRules(rulJson);
      setDailyReports(repJson);
      setError(null);
      setRefreshNonce((n) => n + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach monitoring API.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  // Auto-refresh dashboard every 2.5 seconds while monitoring is active
  useEffect(() => {
    if (!summary?.monitoring_active) return;
    const timer = setInterval(() => {
      loadAll();
    }, 2500);
    return () => clearInterval(timer);
  }, [summary?.monitoring_active, loadAll]);

  const showTempNotice = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice(null), 3500);
  };

  const handleStartMonitoring = async () => {
    setBusyAction('start');
    try {
      const res = await fetch('/api/monitoring/start', { method: 'POST' });
      if (!res.ok) throw new Error('Could not start monitoring.');
      await loadAll();
      showTempNotice('Simulated network monitoring started.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start monitoring.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleStopMonitoring = async () => {
    setBusyAction('stop');
    try {
      const res = await fetch('/api/monitoring/stop', { method: 'POST' });
      if (!res.ok) throw new Error('Could not stop monitoring.');
      await loadAll();
      showTempNotice('Network monitoring paused.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to stop monitoring.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleResetDemo = async () => {
    setBusyAction('reset');
    try {
      const res = await fetch('/api/demo/reset', { method: 'POST' });
      if (!res.ok) throw new Error('Could not reset demo data.');
      await loadAll();
      showTempNotice('Demo database reset with baseline and all 5 anomaly types.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset demo data.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSimulate = async (
    scenario:
      | 'normal'
      | 'high_connection_rate'
      | 'repeated_failed_attempts'
      | 'unknown_device'
      | 'high_traffic_volume'
      | 'abnormal_connection_pattern'
  ) => {
    setBusyAction(`sim:${scenario}`);
    try {
      const res = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      if (!res.ok) throw new Error('Simulation failed.');
      const data = await res.json();
      await loadAll();
      showTempNotice(
        `Simulated ${data.generated} packet(s); ${data.alertsTriggered} rule trigger(s) evaluated.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run simulation.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleLogPacket = async (payload: {
    source_ip: string;
    destination_ip: string;
    destination_port: number;
    protocol: Protocol;
    packet_size: number;
    connection_status: ConnectionStatus;
  }) => {
    const res = await fetch('/api/activities', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      setError('Failed to evaluate packet.');
      return;
    }
    const result = await res.json();
    await loadAll();
    showTempNotice(
      result.isSuspicious
        ? `Packet recorded and flagged (${result.severity}).`
        : 'Normal packet recorded.'
    );
  };

  const handleAlertStatusChange = async (id: number, status: AlertStatus) => {
    const res = await fetch(`/api/alerts/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    if (res.ok) {
      await loadAll();
    }
  };

  const handleUpdateDevice = async (
    id: number,
    patch: { is_known?: number; status?: 'Active' | 'Flagged' | 'Quarantined' }
  ) => {
    const res = await fetch(`/api/devices/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    if (res.ok) {
      await loadAll();
      showTempNotice('Device record updated.');
    }
  };

  const handleSaveRule = async (
    id: number,
    patch: { threshold_value: number; severity: AlertSeverity; enabled: boolean }
  ) => {
    const res = await fetch(`/api/rules/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    if (res.ok) {
      await loadAll();
      showTempNotice('Detection rule threshold updated.');
    }
  };

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#060D1A] text-slate-100 lg:flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Left Sidebar Navigation */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-[#1A2D4F] bg-[#081226] transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-[#1A2D4F] px-5">
          <div className="flex items-center gap-2.5">
            <Shield className="h-5 w-5 text-blue-400" aria-hidden="true" />
            <span className="font-semibold tracking-tight text-slate-100 whitespace-nowrap shrink-0">
              NetGuard NBMS
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="rounded-md p-1 text-slate-400 hover:text-slate-100 lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4" aria-label="Main navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileNavOpen(false);
                }}
                className={`flex w-full items-center justify-between rounded-md px-3 py-2.5 text-sm font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-[#12264D] text-white'
                    : 'text-slate-300 hover:bg-[#0E1E3B] hover:text-white'
                }`}
              >
                <span className="flex items-center gap-3 whitespace-nowrap shrink-0">
                  <Icon
                    className={`h-4 w-4 ${active ? 'text-blue-400' : 'text-slate-400'}`}
                    aria-hidden="true"
                  />
                  <span>{item.label}</span>
                </span>
                {item.id === 'alerts' && (summary?.open_alerts ?? 0) > 0 && (
                  <span className="font-mono text-xs text-amber-400 tabular-nums">
                    {summary?.open_alerts}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#1A2D4F] p-4 text-xs text-slate-400">
          <div className="font-medium text-slate-200">Traffic Source</div>
          <p className="mt-1 leading-relaxed">
            Simulated Traffic Mode active. Optional live packet capture script included in the Python Flask package.
          </p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Bar */}
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-[#1A2D4F] bg-[#081226]/95 px-4 backdrop-blur-sm sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="rounded-md border border-[#1A2D4F] p-2 text-slate-300 hover:text-white lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-sm">
              <span className="hidden text-slate-400 sm:inline">Network Behaviour Monitor</span>
              <span className="hidden text-slate-600 sm:inline">/</span>
              <h1 className="font-semibold text-slate-100 whitespace-nowrap shrink-0">
                {currentNav.label}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={handleResetDemo}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#243E6B] bg-[#0F1F3D] px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-[#152A52] hover:text-white disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5 text-slate-300" aria-hidden="true" />
              <span className="hidden sm:inline">Reset Demo Data</span>
              <span className="sm:hidden">Reset</span>
            </button>

            {summary?.monitoring_active ? (
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={handleStopMonitoring}
                className="inline-flex items-center gap-1.5 rounded-md bg-orange-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-orange-500 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Square className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Stop Monitoring</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={handleStartMonitoring}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Start Monitoring</span>
              </button>
            )}
          </div>
        </header>

        {/* Sub-header mode clarity strip */}
        <div className="border-b border-[#142544] bg-[#071020] px-4 py-2.5 text-xs text-slate-300 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {summary?.monitoring_active && (
                <span
                  className="inline-block h-2 w-2 rounded-full bg-emerald-400 animate-pulse"
                  aria-hidden="true"
                />
              )}
              <span>
                Mode: <strong className="text-blue-300">Simulated Traffic Dataset</strong> ·{' '}
                {summary?.monitoring_active
                  ? 'Streaming simulated packets every 2.5s'
                  : 'Stream paused'}
              </span>
            </div>
            {notice && <span className="text-emerald-400">{notice}</span>}
          </div>
        </div>

        <main className="mx-auto w-full max-w-[1400px] flex-1 p-4 sm:p-6">
          {error && (
            <div className="mb-6 rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-3 text-xs text-red-300">
              {error}
            </div>
          )}

          {loading || !summary ? (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
              {Array.from({ length: 5 }).map((_, i) => (
                <div
                  key={i}
                  className="h-28 animate-pulse rounded-lg border border-[#1A2D4F] bg-[#0B162C]"
                />
              ))}
            </div>
          ) : (
            <>
              {activeTab === 'overview' && (
                <OverviewSection
                  summary={summary}
                  recentActivities={activities}
                  recentAlerts={alerts}
                  onSimulate={handleSimulate}
                  onAlertStatusChange={handleAlertStatusChange}
                  onNavigate={(tab) => setActiveTab(tab)}
                  busyAction={busyAction}
                />
              )}
              {activeTab === 'traffic' && (
                <TrafficSection
                  activities={activities}
                  monitoringActive={summary.monitoring_active}
                  onLogPacket={handleLogPacket}
                />
              )}
              {activeTab === 'alerts' && (
                <AlertsSection
                  alerts={alerts}
                  onAlertStatusChange={handleAlertStatusChange}
                />
              )}
              {activeTab === 'devices' && (
                <DevicesSection devices={devices} onUpdateDevice={handleUpdateDevice} />
              )}
              {activeTab === 'history' && <HistorySection refreshNonce={refreshNonce} />}
              {activeTab === 'reports' && (
                <ReportsRulesSection
                  dailyReports={dailyReports}
                  rules={rules}
                  onSaveRule={handleSaveRule}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
