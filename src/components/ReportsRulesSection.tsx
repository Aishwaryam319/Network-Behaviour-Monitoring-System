import { useState } from 'react';
import { Download, Save } from 'lucide-react';
import type { AlertSeverity, DailyReportRow, DetectionRule } from '../types/monitoring.ts';
import { ActivityTimelineChart } from './TrafficCharts.tsx';

interface ReportsRulesSectionProps {
  dailyReports: DailyReportRow[];
  rules: DetectionRule[];
  onSaveRule: (
    id: number,
    patch: { threshold_value: number; severity: AlertSeverity; enabled: boolean }
  ) => Promise<void>;
}

export function ReportsRulesSection({
  dailyReports,
  rules,
  onSaveRule,
}: ReportsRulesSectionProps) {
  const [drafts, setDrafts] = useState<
    Record<number, { threshold_value: number; severity: AlertSeverity; enabled: boolean }>
  >({});
  const [savingId, setSavingId] = useState<number | null>(null);
  const [savedId, setSavedId] = useState<number | null>(null);

  const getDraft = (rule: DetectionRule) => {
    return (
      drafts[rule.id] ?? {
        threshold_value: rule.threshold_value,
        severity: rule.severity,
        enabled: rule.enabled === 1,
      }
    );
  };

  const updateDraft = (
    rule: DetectionRule,
    partial: Partial<{ threshold_value: number; severity: AlertSeverity; enabled: boolean }>
  ) => {
    const current = getDraft(rule);
    setDrafts((prev) => ({
      ...prev,
      [rule.id]: { ...current, ...partial },
    }));
  };

  const handleSave = async (rule: DetectionRule) => {
    const draft = getDraft(rule);
    setSavingId(rule.id);
    try {
      await onSaveRule(rule.id, draft);
      setSavedId(rule.id);
      setTimeout(() => setSavedId(null), 2000);
    } finally {
      setSavingId(null);
    }
  };

  const chartData = [...dailyReports]
    .reverse()
    .map((r) => ({ bucket: r.day, normal: r.normal_activities, suspicious: r.suspicious_activities }));

  return (
    <div className="space-y-6">
      {/* Daily Activity Report + CSV Download */}
      <section className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
        <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Daily Network Activity &amp; Compliance Report
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Aggregated daily breakdown of normal vs. suspicious network activity stored in SQLite
            </p>
          </div>
          <a
            href="/api/reports/export.csv"
            download="network-behaviour-report.csv"
            className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Download CSV Report</span>
          </a>
        </div>

        {chartData.length > 0 && (
          <div className="mb-6">
            <ActivityTimelineChart data={chartData} />
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#1A2D4F] text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Date</th>
                <th className="py-2.5 pr-4 text-right font-medium">Total Activities</th>
                <th className="py-2.5 pr-4 text-right font-medium">Normal Traffic</th>
                <th className="py-2.5 pr-4 text-right font-medium">Suspicious Traffic</th>
                <th className="py-2.5 pr-4 text-right font-medium">Data Volume</th>
                <th className="py-2.5 text-right font-medium">Alerts Generated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132342]">
              {dailyReports.map((row) => (
                <tr key={row.day} className="hover:bg-[#0F1F3D]/70">
                  <td className="py-3 pr-4 font-mono text-slate-100 tabular-nums">{row.day}</td>
                  <td className="py-3 pr-4 text-right font-mono text-slate-200 tabular-nums">
                    {row.total_activities.toLocaleString()}
                  </td>
                  <td className="py-3 pr-4 text-right font-mono text-emerald-400 tabular-nums">
                    {row.normal_activities.toLocaleString()}
                  </td>
                  <td className="py-3 pr-4 text-right font-mono text-amber-400 tabular-nums">
                    {row.suspicious_activities.toLocaleString()}
                  </td>
                  <td className="py-3 pr-4 text-right font-mono text-slate-300 tabular-nums">
                    {(row.total_bytes / 1024).toFixed(1)} KB
                  </td>
                  <td className="py-3 text-right font-mono text-red-400 tabular-nums">
                    {row.alert_count.toLocaleString()}
                  </td>
                </tr>
              ))}
              {dailyReports.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    No daily report data available yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Configurable Rule-Based Detection Thresholds */}
      <section className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
        <div className="mb-4">
          <h2 className="text-base font-semibold text-slate-100">
            Configurable Detection Rules
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Adjust rule thresholds used for anomaly detection. Note: These values are demonstration rules for educational network monitoring and are not universal production security standards.
          </p>
        </div>

        <div className="divide-y divide-[#132342]">
          {rules.map((rule) => {
            const draft = getDraft(rule);
            const isSaving = savingId === rule.id;
            const isSaved = savedId === rule.id;

            return (
              <div
                key={rule.id}
                className="flex flex-col gap-4 py-4 lg:flex-row lg:items-center lg:justify-between"
              >
                <div className="max-w-xl">
                  <div className="flex items-center gap-3">
                    <h3 className="text-sm font-semibold text-slate-100">{rule.rule_name}</h3>
                    <span className="font-mono text-xs text-slate-400">{rule.unit}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{rule.description}</p>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <label className="flex items-center gap-2 text-xs text-slate-300">
                    <input
                      type="checkbox"
                      checked={draft.enabled}
                      onChange={(e) => updateDraft(rule, { enabled: e.target.checked })}
                      className="h-4 w-4 rounded border-[#243E6B] bg-[#060D1A] accent-blue-600"
                    />
                    <span>Enabled</span>
                  </label>

                  <label className="flex items-center gap-2 text-xs text-slate-300">
                    <span>Threshold</span>
                    <input
                      type="number"
                      min={1}
                      value={draft.threshold_value}
                      onChange={(e) =>
                        updateDraft(rule, { threshold_value: Number(e.target.value) || 1 })
                      }
                      className="w-24 rounded-md border border-[#243E6B] bg-[#060D1A] px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                    />
                  </label>

                  <select
                    value={draft.severity}
                    onChange={(e) =>
                      updateDraft(rule, { severity: e.target.value as AlertSeverity })
                    }
                    aria-label={`Severity for ${rule.rule_name}`}
                    className="rounded-md border border-[#243E6B] bg-[#060D1A] px-2.5 py-1.5 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                  >
                    <option value="Low">Low</option>
                    <option value="Medium">Medium</option>
                    <option value="High">High</option>
                    <option value="Critical">Critical</option>
                  </select>

                  <button
                    type="button"
                    disabled={isSaving}
                    onClick={() => handleSave(rule)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#243E6B] bg-[#0F1F3D] px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-blue-500/60 hover:bg-[#152A52] disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Save className="h-3.5 w-3.5 text-blue-400" aria-hidden="true" />
                    <span>{isSaving ? 'Saving...' : isSaved ? 'Saved' : 'Save Rule'}</span>
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
