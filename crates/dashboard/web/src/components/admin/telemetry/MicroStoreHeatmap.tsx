import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { latency, number, percent } from '@/lib/format';
import type { AgentCardView, DeviceInfo } from '@/lib/types';
import { cn } from '@/lib/utils';
import type { MicroStoreCell } from '../types';

export interface HeatmapSlot {
  slotIndex: number;
  cell: MicroStoreCell | null;
  device: DeviceInfo | null;
  nodeId?: string;
}

export function buildHeatmapSlots(
  microStores: MicroStoreCell[],
  agents: AgentCardView[],
  fallbackDevices: DeviceInfo[],
): HeatmapSlot[] {
  const deviceEntries: Array<{ device: DeviceInfo; nodeId?: string; latencyMs: number }> = [];
  for (const agent of agents) {
    for (const dev of agent.devices) {
      deviceEntries.push({
        device: dev,
        nodeId: agent.node_id,
        latencyMs: agent.p99_ms ?? 0,
      });
    }
  }
  if (deviceEntries.length === 0) {
    for (const dev of fallbackDevices) {
      deviceEntries.push({ device: dev, nodeId: undefined, latencyMs: 0 });
    }
  }

  return Array.from({ length: 64 }, (_, idx) => {
    const cell = microStores[idx] ?? null;
    const devEntry = deviceEntries[idx] ?? null;

    if (!cell && !devEntry) {
      return { slotIndex: idx, cell: null, device: null };
    }

    const syntheticDevice: DeviceInfo = devEntry?.device ?? {
      id: idx,
      uuid: cell?.id ?? `ms-${String(idx).padStart(2, '0')}`,
      kind: 'micro_store',
      state: (cell?.pressure_pct ?? 0) >= 85 ? 'degraded' : 'ready',
      capacity_bytes: Math.max(cell?.memory_lease_bytes ?? 0, 1),
      observed_capacity_bytes: Math.max(cell?.memory_lease_bytes ?? 0, 1),
      committed_bytes: Math.round(
        (Math.max(cell?.memory_lease_bytes ?? 0, 1) * Math.min(100, cell?.pressure_pct ?? 0)) / 100,
      ),
      pending_bytes: 0,
      logical_sector_bytes: 4096,
      physical_sector_bytes: 4096,
    };

    const resolvedCell: MicroStoreCell = cell ?? {
      id: `${devEntry?.nodeId ? `${devEntry.nodeId}:` : ''}dev-${String(syntheticDevice.id).padStart(2, '0')}`,
      latency_ms: devEntry?.latencyMs ?? 0,
      pressure_pct: percent(syntheticDevice.committed_bytes, syntheticDevice.capacity_bytes),
      in_flight_maintenance: [],
      memory_lease_bytes: syntheticDevice.committed_bytes,
    };

    const derivedNodeId =
      devEntry?.nodeId ??
      (cell?.id.includes(':') ? cell.id.split(':')[0] : cell?.id);

    return {
      slotIndex: idx,
      cell: resolvedCell,
      device: syntheticDevice,
      nodeId: derivedNodeId,
    };
  });
}

function cellColorClass(cell: MicroStoreCell): string {
  if (cell.pressure_pct >= 85 || cell.latency_ms >= 20) {
    return 'bg-[#b91c1c] border-[#991b1b] text-[#ffffff]';
  }
  if (cell.pressure_pct >= 65 || cell.in_flight_maintenance.length > 0) {
    return 'bg-[#d97706] border-[#b45309] text-[#ffffff]';
  }
  if (cell.pressure_pct >= 30) {
    return 'bg-[#161616] border-[#161616] text-[#ffffff]';
  }
  return 'bg-[#525252] border-[#404040] text-[#ffffff]';
}

export function MicroStoreHeatmap({
  slots,
  onSelectSlot,
}: {
  slots: HeatmapSlot[];
  onSelectSlot: (device: DeviceInfo, nodeId?: string) => void;
}) {
  const activeCount = slots.filter((s) => s.cell !== null).length;

  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between text-xs">
        <span className="font-mono-gamja tabular-nums text-[#595959]">
          {activeCount} / 64 Micro-Stores active
        </span>
        <div className="flex items-center gap-2.5 text-[11px] text-[#595959]">
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-xs bg-[#161616]" /> Normal
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-xs bg-[#d97706]" /> Warm
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-xs bg-[#b91c1c]" /> Hot
          </span>
        </div>
      </div>

      <div className="grid grid-cols-8 gap-1.5" role="grid" aria-label="64-cell Micro-Store heatmap">
        {slots.map((slot) => {
          if (!slot.cell || !slot.device) {
            return (
              <div
                key={slot.slotIndex}
                className="aspect-square rounded-md border border-[#efefef] bg-[#f5f5f5]"
                aria-hidden="true"
              />
            );
          }
          const cell = slot.cell;
          const device = slot.device;
          return (
            <Tooltip key={slot.slotIndex}>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={() => onSelectSlot(device, slot.nodeId)}
                  aria-label={`Inspect ${cell.id}`}
                  className={cn(
                    'aspect-square w-full rounded-md border transition-gamja-fast hover:scale-105 focus-visible:outline-2 focus-visible:outline-[#161616]',
                    cellColorClass(cell),
                  )}
                />
              </TooltipTrigger>
              <TooltipContent>
                <div className="space-y-0.5 font-mono-gamja tabular-nums">
                  <div className="font-semibold">{cell.id}</div>
                  <div>Latency: {latency(cell.latency_ms)} ms</div>
                  <div>Pressure: {number(cell.pressure_pct, 1)}%</div>
                  {cell.in_flight_maintenance.length > 0 && (
                    <div>Maint: {cell.in_flight_maintenance.join(', ')}</div>
                  )}
                </div>
              </TooltipContent>
            </Tooltip>
          );
        })}
      </div>
    </div>
  );
}
