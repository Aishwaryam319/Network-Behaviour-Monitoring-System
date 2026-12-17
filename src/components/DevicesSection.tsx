import type { Device } from '../types/monitoring.ts';
import { formatDateTime } from './OverviewSection.tsx';

interface DevicesSectionProps {
  devices: Device[];
  onUpdateDevice: (
    id: number,
    patch: { is_known?: number; status?: 'Active' | 'Flagged' | 'Quarantined' }
  ) => Promise<void>;
}

export function DevicesSection({ devices, onUpdateDevice }: DevicesSectionProps) {
  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
        <h2 className="text-base font-semibold text-slate-100">Monitored Devices Inventory</h2>
        <p className="mt-0.5 text-xs text-slate-400">
          Devices communicating across the network segment. Unregistered hosts are flagged automatically by the Unknown Device rule.
        </p>
      </div>

      <div className="rounded-lg border border-[#1A2D4F] bg-[#0B162C] p-5">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#1A2D4F] text-slate-400">
                <th className="py-2.5 pr-4 font-medium">IP Address</th>
                <th className="py-2.5 pr-4 font-medium">MAC Address</th>
                <th className="py-2.5 pr-4 font-medium">Hostname</th>
                <th className="py-2.5 pr-4 font-medium">Type</th>
                <th className="py-2.5 pr-4 font-medium">Trust</th>
                <th className="py-2.5 pr-4 text-right font-medium">Activities</th>
                <th className="py-2.5 pr-4 text-right font-medium">Open Alerts</th>
                <th className="py-2.5 pr-4 font-medium">Last Seen</th>
                <th className="py-2.5 pr-4 font-medium">Status</th>
                <th className="py-2.5 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132342]">
              {devices.map((dev) => (
                <tr key={dev.id} className="hover:bg-[#0F1F3D]/70">
                  <td className="py-3 pr-4 font-mono text-slate-100 tabular-nums">
                    {dev.ip_address}
                  </td>
                  <td className="py-3 pr-4 font-mono text-slate-400 tabular-nums">
                    {dev.mac_address}
                  </td>
                  <td className="py-3 pr-4 text-slate-200">{dev.hostname}</td>
                  <td className="py-3 pr-4 text-slate-300">{dev.device_type}</td>
                  <td
                    className={`py-3 pr-4 font-medium ${
                      dev.is_known ? 'text-emerald-400' : 'text-amber-400'
                    }`}
                  >
                    {dev.is_known ? 'Known' : 'Unknown'}
                  </td>
                  <td className="py-3 pr-4 text-right font-mono text-slate-200 tabular-nums">
                    {(dev.activity_count ?? 0).toLocaleString()}
                  </td>
                  <td
                    className={`py-3 pr-4 text-right font-mono tabular-nums ${
                      (dev.alert_count ?? 0) > 0 ? 'text-red-400 font-semibold' : 'text-slate-400'
                    }`}
                  >
                    {(dev.alert_count ?? 0).toLocaleString()}
                  </td>
                  <td className="py-3 pr-4 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                    {formatDateTime(dev.last_seen)}
                  </td>
                  <td
                    className={`py-3 pr-4 font-medium ${
                      dev.status === 'Active'
                        ? 'text-emerald-400'
                        : dev.status === 'Flagged'
                          ? 'text-amber-400'
                          : 'text-red-400'
                    }`}
                  >
                    {dev.status}
                  </td>
                  <td className="py-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-3">
                      {!dev.is_known || dev.status !== 'Active' ? (
                        <button
                          type="button"
                          onClick={() =>
                            onUpdateDevice(dev.id, { is_known: 1, status: 'Active' })
                          }
                          className="font-medium text-emerald-400 hover:text-emerald-300 cursor-pointer"
                        >
                          Authorize
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onUpdateDevice(dev.id, { status: 'Quarantined' })}
                          className="font-medium text-orange-400 hover:text-orange-300 cursor-pointer"
                        >
                          Quarantine
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {devices.length === 0 && (
                <tr>
                  <td colSpan={10} className="py-8 text-center text-slate-400">
                    No monitored devices found.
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
