import { useEffect, useState } from 'react';
import { Download, RotateCcw } from 'lucide-react';
import type { NetworkActivity } from '../types/monitoring.ts';
import { formatDateTime, severityTextClass } from './OverviewSection.tsx';

export function HistorySection({ refreshNonce }: { refreshNonce: number }) {
  const [ipFilter, setIpFilter] = useState('');
  const [protocolFilter, setProtocolFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [rows, setRows] = useState<NetworkActivity[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const params = new URLSearchParams();
    if (ipFilter.trim()) params.set('ip', ipFilter.trim());
    if (protocolFilter !== 'ALL') params.set('protocol', protocolFilter);
    if (severityFilter !== 'ALL') params.set('severity', severityFilter);
    params.set('limit', '200');

    setLoading(true);
    fetch(`/api/activities?${params.toString()}`)
      .then((r) => {
        if (!r.ok) throw new Error('Failed to load activity history');
        return r.json();
      })
      .then((data: NetworkActivity[]) => {
        if (active) {
          setRows(data);
          setError(null);
        }
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [ipFilter, protocolFilter, severityFilter, refreshNonce]);

  const exportUrl = () => {
    const params = new URLSearchParams();
    if (ipFilter.trim()) params.set('ip', ipFilter.trim());
    if (protocolFilter !== 'ALL') params.set('protocol', protocolFilter);
    if (severityFilter !== 'ALL') params.set('severity', severityFilter);
    return `/api/reports/export.csv?${params.toString()}`;
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-100">Activity History</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Search and filter historical records stored in SQLite by IP address, protocol, or severity
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <input
            type="text"
            value={ipFilter}
            onChange={(e) => setIpFilter(e.target.value)}
            placeholder="IP address (e.g. 192.168.1.15)"
            aria-label="Filter history by IP address"
            className="rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <select
            value={protocolFilter}
            onChange={(e) => setProtocolFilter(e.target.value)}
            aria-label="Filter history by protocol"
            className="rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-1.5 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
          >
            <option value="ALL">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
          </select>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter history by severity"
            className="rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-1.5 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
          >
            <option value="ALL">All Severities</option>
            <option value="Normal">Normal</option>
            <option value="Low">Low</option>
            <option value="Medium">Medium</option>
            <option value="High">High</option>
            <option value="Critical">Critical</option>
          </select>
          <button
            type="button"
            onClick={() => {
              setIpFilter('');
              setProtocolFilter('ALL');
              setSeverityFilter('ALL');
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#243E6B] bg-[#0F1F3D] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#152A52] cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Clear</span>
          </button>
          <a
            href={exportUrl()}
            download="network-behaviour-report.csv"
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export CSV</span>
          </a>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
        <div className="mb-3 flex items-center justify-between text-xs text-slate-400">
          <span>
            Showing <strong className="font-mono text-slate-200">{rows.length}</strong> matching
            SQLite records
          </span>
          {loading && <span>Refreshing...</span>}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#1A2D4F] text-slate-400">
                <th className="py-2.5 pr-4 font-medium">ID</th>
                <th className="py-2.5 pr-4 font-medium">Timestamp</th>
                <th className="py-2.5 pr-4 font-medium">Source IP</th>
                <th className="py-2.5 pr-4 font-medium">Destination IP</th>
                <th className="py-2.5 pr-4 font-medium">Protocol</th>
                <th className="py-2.5 pr-4 text-right font-medium">Bytes</th>
                <th className="py-2.5 pr-4 font-medium">Status</th>
                <th className="py-2.5 pr-4 font-medium">Severity</th>
                <th className="py-2.5 font-medium">Detection Note</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132342]">
              {rows.map((row) => (
                <tr key={row.id} className="hover:bg-[#0F1F3D]/70">
                  <td className="py-2.5 pr-4 font-mono text-slate-500 tabular-nums">#{row.id}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                    {formatDateTime(row.timestamp)}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-200 tabular-nums">
                    {row.source_ip}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300 tabular-nums">
                    {row.destination_ip}:{row.destination_port}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-200">{row.protocol}</td>
                  <td className="py-2.5 pr-4 text-right font-mono text-slate-200 tabular-nums">
                    {row.packet_size.toLocaleString()}
                  </td>
                  <td
                    className={`py-2.5 pr-4 font-medium ${
                      row.connection_status === 'Success' ? 'text-emerald-400' : 'text-orange-400'
                    }`}
                  >
                    {row.connection_status}
                  </td>
                  <td className={`py-2.5 pr-4 font-semibold ${severityTextClass(row.severity)}`}>
                    {row.severity}
                  </td>
                  <td className="py-2.5 text-slate-400">
                    {row.anomaly_reason ?? 'Normal baseline'}
                  </td>
                </tr>
              ))}
              {!loading && rows.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-slate-400">
                    No activity records matched the selected filters.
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
