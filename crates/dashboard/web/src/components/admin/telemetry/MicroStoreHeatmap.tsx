import { t } from '@/lib/i18n';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { latency, number } from '@/lib/format';
import type { AgentCardView, DeviceInfo } from '@/lib/types';
import { cn } from '@/lib/utils';
import type { MicroStoreCell } from '../types';

const HEATMAP_SLOT_COUNT = 64;

type DeviceMatch = { device: DeviceInfo; nodeId: string };

export type HeatmapSlot = { slotIndex: number } & (
  | { kind: 'empty' }
  | { kind: 'telemetry-only'; cell: MicroStoreCell }
  | ({ kind: 'device'; cell: MicroStoreCell } & DeviceMatch)
);

export function buildHeatmapSlots(
  microStores: MicroStoreCell[],
  agents: AgentCardView[],
): HeatmapSlot[] {
  const visibleCells = microStores.slice(0, HEATMAP_SLOT_COUNT);
  const visibleIds = new Set(visibleCells.map((cell) => cell.id));
  const matches = new Map<string, DeviceMatch | null>();

  // telemetry_bands.rs emits node-only IDs or `node_id:disk-device_id`.
  // Index only identities that will be shown; never pair independent snapshots by position.
  if (visibleIds.size > 0) {
    for (const agent of agents) {
      for (const device of agent.devices) {
        const id = `${agent.node_id}:disk-${device.id}`;
        if (visibleIds.has(id)) {
          // An ambiguous snapshot identity cannot safely identify a detail target.
          matches.set(id, matches.has(id) ? null : { device, nodeId: agent.node_id });
        }
      }
    }
  }

  return Array.from({ length: HEATMAP_SLOT_COUNT }, (_, slotIndex): HeatmapSlot => {
    const cell = visibleCells[slotIndex];
    if (!cell) {
      return { slotIndex, kind: 'empty' };
    }

    const match = matches.get(cell.id);
    return match
      ? { slotIndex, kind: 'device', cell, ...match }
      : { slotIndex, kind: 'telemetry-only', cell };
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
  onSelectSlot: (device: DeviceInfo, nodeId: string) => void;
}) {
  const activeCount = slots.filter((s) => s.kind !== 'empty').length;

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
          if (slot.kind === 'empty') {
            return (
              <div
                key={slot.slotIndex}
                className="aspect-square rounded-md border border-line-soft bg-wash"
                aria-hidden="true"
              />
            );
          }
          const cell = slot.cell;
          return (
            <Tooltip key={slot.slotIndex}>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={
                    slot.kind === 'device'
                      ? () => onSelectSlot(slot.device, slot.nodeId)
                      : undefined
                  }
                  aria-disabled={slot.kind === 'telemetry-only' || undefined}
                  aria-label={
                    slot.kind === 'device' ? t('telemetry.inspect', { id: cell.id }) : cell.id
                  }
                  className={cn(
                    'aspect-square w-full rounded-md border transition-gamja-fast focus-visible:outline-2 focus-visible:outline-ink',
                    slot.kind === 'device' ? 'hover:scale-105' : 'cursor-default border-dashed',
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
