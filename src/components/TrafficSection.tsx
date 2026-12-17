import { useState, type FormEvent } from 'react';
import { Plus, Send } from 'lucide-react';
import type { ConnectionStatus, NetworkActivity, Protocol } from '../types/monitoring.ts';
import { formatDateTime, severityTextClass } from './OverviewSection.tsx';

interface TrafficSectionProps {
  activities: NetworkActivity[];
  monitoringActive: boolean;
  onLogPacket: (payload: {
    source_ip: string;
    destination_ip: string;
    destination_port: number;
    protocol: Protocol;
    packet_size: number;
    connection_status: ConnectionStatus;
  }) => Promise<void>;
}

export function TrafficSection({
  activities,
  monitoringActive,
  onLogPacket,
}: TrafficSectionProps) {
  const [showForm, setShowForm] = useState(false);
  const [sourceIp, setSourceIp] = useState('192.168.1.199');
  const [destIp, setDestIp] = useState('192.168.1.25');
  const [destPort, setDestPort] = useState(22);
  const [protocol, setProtocol] = useState<Protocol>('TCP');
  const [packetSize, setPacketSize] = useState(14500);
  const [connStatus, setConnStatus] = useState<ConnectionStatus>('Failed');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await onLogPacket({
        source_ip: sourceIp,
        destination_ip: destIp,
        destination_port: Number(destPort),
        protocol,
        packet_size: Number(packetSize),
        connection_status: connStatus,
      });
      setShowForm(false);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Network Traffic Stream
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {monitoringActive
              ? 'Simulated traffic stream is actively recording new packets every 2.5 seconds.'
              : 'Monitoring is paused. Click Start Monitoring in the top bar or inject a test packet below.'}
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowForm((v) => !v)}
          className="inline-flex items-center gap-2 rounded-md border border-blue-500/50 bg-blue-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{showForm ? 'Close Test Form' : 'Test Custom Packet'}</span>
        </button>
      </div>

      {showForm && (
        <form
          onSubmit={handleSubmit}
          className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5"
        >
          <h3 className="mb-3 text-sm font-semibold text-slate-100">
            Submit Custom Packet to Anomaly Detector
          </h3>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-6">
            <label className="block text-xs text-slate-300">
              Source IP
              <input
                type="text"
                required
                value={sourceIp}
                onChange={(e) => setSourceIp(e.target.value)}
                className="mt-1 w-full rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </label>
            <label className="block text-xs text-slate-300">
              Destination IP
              <input
                type="text"
                required
                value={destIp}
                onChange={(e) => setDestIp(e.target.value)}
                className="mt-1 w-full rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </label>
            <label className="block text-xs text-slate-300">
              Port
              <input
                type="number"
                min={0}
                max={65535}
                value={destPort}
                onChange={(e) => setDestPort(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </label>
            <label className="block text-xs text-slate-300">
              Protocol
              <select
                value={protocol}
                onChange={(e) => setProtocol(e.target.value as Protocol)}
                className="mt-1 w-full rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              >
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="ICMP">ICMP</option>
              </select>
            </label>
            <label className="block text-xs text-slate-300">
              Packet Size (bytes)
              <input
                type="number"
                min={1}
                max={1000000}
                value={packetSize}
                onChange={(e) => setPacketSize(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </label>
            <label className="block text-xs text-slate-300">
              Connection Status
              <select
                value={connStatus}
                onChange={(e) => setConnStatus(e.target.value as ConnectionStatus)}
                className="mt-1 w-full rounded-md border border-[#243E6B] bg-[#060D1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              >
                <option value="Success">Success</option>
                <option value="Failed">Failed</option>
                <option value="Blocked">Blocked</option>
                <option value="Timeout">Timeout</option>
              </select>
            </label>
          </div>
          <div className="mt-4 flex justify-end">
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50 cursor-pointer"
            >
              <Send className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{submitting ? 'Evaluating...' : 'Evaluate & Record Packet'}</span>
            </button>
          </div>
        </form>
      )}

      <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#1A2D4F] text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Timestamp</th>
                <th className="py-2.5 pr-4 font-medium">Source IP</th>
                <th className="py-2.5 pr-4 font-medium">Destination IP</th>
                <th className="py-2.5 pr-4 font-medium">Protocol</th>
                <th className="py-2.5 pr-4 text-right font-medium">Packet Size</th>
                <th className="py-2.5 pr-4 font-medium">Connection Status</th>
                <th className="py-2.5 pr-4 font-medium">Classification</th>
                <th className="py-2.5 font-medium">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132342]">
              {activities.map((item) => (
                <tr key={item.id} className="hover:bg-[#0F1F3D]/70">
                  <td className="py-2.5 pr-4 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                    {formatDateTime(item.timestamp)}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-200 tabular-nums">
                    {item.source_ip}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300 tabular-nums">
                    {item.destination_ip}:{item.destination_port}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-200">{item.protocol}</td>
                  <td className="py-2.5 pr-4 text-right font-mono text-slate-200 tabular-nums">
                    {item.packet_size.toLocaleString()} B
                  </td>
                  <td
                    className={`py-2.5 pr-4 font-medium ${
                      item.connection_status === 'Success'
                        ? 'text-emerald-400'
                        : 'text-orange-400'
                    }`}
                  >
                    {item.connection_status}
                  </td>
                  <td className="py-2.5 pr-4">
                    <span className={`font-medium ${severityTextClass(item.severity)}`}>
                      {item.severity}
                    </span>
                    {item.anomaly_reason && (
                      <span className="ml-2 text-slate-400">· {item.anomaly_reason}</span>
                    )}
                  </td>
                  <td className="py-2.5 text-slate-400">{item.traffic_source}</td>
                </tr>
              ))}
              {activities.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-400">
                    No network packets recorded yet.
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
