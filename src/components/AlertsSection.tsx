import { useState } from 'react';
import type { AlertStatus, SecurityAlert } from '../types/monitoring.ts';
import { formatDateTime, severityTextClass } from './OverviewSection.tsx';

interface AlertsSectionProps {
  alerts: SecurityAlert[];
  onAlertStatusChange: (id: number, status: AlertStatus) => Promise<void>;
}

export function AlertsSection({ alerts, onAlertStatusChange }: AlertsSectionProps) {
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [ipSearch, setIpSearch] = useState<string>('');

  const filtered = alerts.filter((a) => {
    if (severityFilter !== 'ALL' && a.severity !== severityFilter) return false;
    if (statusFilter !== 'ALL' && a.status !== statusFilter) return false;
    if (ipSearch.trim() && !a.source_ip.includes(ipSearch.trim())) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-100">Security Alerts</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Alerts generated automatically by the 5 rule-based detectors and stored in SQLite
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <input
            type="text"
            value={ipSearch}
            onChange={(e) => setIpSearch(e.target.value)}
            placeholder="Filter by Source IP..."
            aria-label="Filter alerts by source IP"
            className="rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter alerts by severity"
            className="rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-1.5 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
          >
            <option value="ALL">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter alerts by status"
            className="rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-1.5 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
          >
            <option value="ALL">All Statuses</option>
            <option value="Open">Open</option>
            <option value="Acknowledged">Acknowledged</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>
      </div>

      <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#1A2D4F] text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Detected At</th>
                <th className="py-2.5 pr-4 font-medium">Source IP</th>
                <th className="py-2.5 pr-4 font-medium">Suspicious Behaviour</th>
                <th className="py-2.5 pr-4 font-medium">Severity</th>
                <th className="py-2.5 pr-4 font-medium">Details</th>
                <th className="py-2.5 pr-4 font-medium">Status</th>
                <th className="py-2.5 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132342]">
              {filtered.map((alert) => (
                <tr key={alert.id} className="hover:bg-[#0F1F3D]/70">
                  <td className="py-3 pr-4 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                    {formatDateTime(alert.detected_at)}
                  </td>
                  <td className="py-3 pr-4 font-mono text-slate-100 tabular-nums">
                    {alert.source_ip}
                  </td>
                  <td className="py-3 pr-4 font-medium text-slate-200">{alert.alert_type}</td>
                  <td className={`py-3 pr-4 font-semibold ${severityTextClass(alert.severity)}`}>
                    {alert.severity}
                  </td>
                  <td className="max-w-md py-3 pr-4 text-slate-300">{alert.description}</td>
                  <td className="py-3 pr-4 text-slate-300">{alert.status}</td>
                  <td className="py-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-3">
                      {alert.status !== 'Acknowledged' && (
                        <button
                          type="button"
                          onClick={() => onAlertStatusChange(alert.id, 'Acknowledged')}
                          className="font-medium text-blue-400 hover:text-blue-300 cursor-pointer"
                        >
                          Acknowledge
                        </button>
                      )}
                      {alert.status !== 'Resolved' ? (
                        <button
                          type="button"
                          onClick={() => onAlertStatusChange(alert.id, 'Resolved')}
                          className="font-medium text-emerald-400 hover:text-emerald-300 cursor-pointer"
                        >
                          Resolve
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onAlertStatusChange(alert.id, 'Open')}
                          className="font-medium text-slate-400 hover:text-slate-200 cursor-pointer"
                        >
                          Reopen
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    No security alerts match your current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
