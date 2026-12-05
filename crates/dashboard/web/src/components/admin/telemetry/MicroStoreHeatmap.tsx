import { t } from '@/lib/i18n';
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
    return 'bg-danger border-danger-strong text-on-solid';
  }
  if (cell.pressure_pct >= 65 || cell.in_flight_maintenance.length > 0) {
    return 'bg-warn border-warn-ink text-on-solid';
  }
  if (cell.pressure_pct >= 30) {
    return 'bg-ink border-ink text-on-solid';
  }
  return 'bg-series-3 border-series-2 text-on-solid';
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
        <span className="tabular-nums text-muted">
          {t('telemetry.micro_stores_active', { active: activeCount })}
        </span>
        <div className="flex items-center gap-2.5 text-2xs text-muted">
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-xs bg-ink" /> {t('telemetry.normal')}
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-xs bg-warn" /> {t('telemetry.warm')}
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-xs bg-danger" /> {t('telemetry.hot')}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-8 gap-1.5" role="grid" aria-label={t('telemetry.heatmap')}>
        {slots.map((slot) => {
          if (!slot.cell || !slot.device) {
            return (
              <div
                key={slot.slotIndex}
                className="aspect-square rounded-md border border-line-soft bg-wash"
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
                  aria-label={t('telemetry.inspect', { id: cell.id })}
                  className={cn(
                    'aspect-square w-full rounded-md border transition-gamja-fast hover:scale-105 focus-visible:outline-2 focus-visible:outline-ink',
                    cellColorClass(cell),
                  )}
                />
              </TooltipTrigger>
              <TooltipContent>
                <div className="space-y-0.5 font-code tabular-nums">
                  <div className="font-semibold">{cell.id}</div>
                  <div>{t('telemetry.latency_ms', { value: latency(cell.latency_ms) })}</div>
                  <div>{t('telemetry.pressure_pct', { value: number(cell.pressure_pct, 1) })}</div>
                  {cell.in_flight_maintenance.length > 0 && (
                    <div>{t('telemetry.maint', { value: cell.in_flight_maintenance.join(', ') })}</div>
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
