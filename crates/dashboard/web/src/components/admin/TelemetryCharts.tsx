import * as React from 'react';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { byteText, compact, latency, number, percent, timeLabel } from '@/lib/format';
import type { AgentCardView, DeviceInfo } from '@/lib/types';
import { cn } from '@/lib/utils';
import type {
  CapacityWaterfall,
  MicroStoreCell,
  QosPipeStats,
  ReadWritePoint,
  ReadWriteSeries,
  WorkloadMix,
} from './types';

export function SparklineSvg({
  values,
  strokeClass = 'stroke-[#161616]',
  fillClass = 'fill-[#161616]/10',
  ariaLabel,
}: {
  values: number[];
  strokeClass?: string;
  fillClass?: string;
  ariaLabel: string;
}) {
  const safe = values.length >= 2 ? values : [0, 0];
  const min = Math.min(...safe);
  const max = Math.max(...safe);
  const span = max - min || 1;
  const w = 120;
  const h = 32;
  const pad = 2;

  const coords = safe.map((v, idx) => {
    const x = pad + (idx / (safe.length - 1)) * (w - pad * 2);
    const y = h - pad - ((v - min) / span) * (h - pad * 2);
    return { x, y };
  });

  const linePath = coords
    .map((pt, i) => `${i === 0 ? 'M' : 'L'}${pt.x.toFixed(1)},${pt.y.toFixed(1)}`)
    .join(' ');
  const areaPath = `${linePath} L${coords[coords.length - 1].x.toFixed(1)},${h} L${coords[0].x.toFixed(1)},${h} Z`;

  return (
    <svg
      viewBox={`0 0 ${w} ${h}`}
      className="h-8 w-28 shrink-0 overflow-visible"
      role="img"
      aria-label={ariaLabel}
    >
      <path d={areaPath} className={fillClass} />
      <path d={linePath} fill="none" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" className={strokeClass} />
    </svg>
  );
}

export function ReadWriteDualChart({
  series,
}: {
  series: ReadWriteSeries;
}) {
  const [range, setRange] = React.useState<'15m' | '1h' | '6h'>('15m');
  const points: ReadWritePoint[] = series[range] ?? [];

  const w = 560;
  const h = 180;
  const padL = 44;
  const padR = 14;
  const padT = 14;
  const padB = 26;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const maxVal = Math.max(
    1,
    ...points.flatMap((p) => [p.read_iops + p.write_iops > 0 ? p.read_iops : p.read_bps, p.read_iops + p.write_iops > 0 ? p.write_iops : p.write_bps]),
  );
  const useIops = points.some((p) => p.read_iops > 0 || p.write_iops > 0);

  const buildPath = (getter: (p: ReadWritePoint) => number) => {
    if (points.length === 0) return '';
    if (points.length === 1) {
      const y = padT + plotH - (getter(points[0]) / maxVal) * plotH;
      return `M${padL},${y.toFixed(1)} L${padL + plotW},${y.toFixed(1)}`;
    }
    return points
      .map((p, idx) => {
        const x = padL + (idx / (points.length - 1)) * plotW;
        const y = padT + plotH - (Math.max(0, getter(p)) / maxVal) * plotH;
        return `${idx === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  };

  const readGetter = (p: ReadWritePoint) => (useIops ? p.read_iops : p.read_bps);
  const writeGetter = (p: ReadWritePoint) => (useIops ? p.write_iops : p.write_bps);
  const readPath = buildPath(readGetter);
  const writePath = buildPath(writeGetter);
  const latest = points[points.length - 1];

  const yTicks = [0, 0.5, 1].map((frac) => ({
    y: padT + plotH * (1 - frac),
    label: useIops ? compact(maxVal * frac) : byteText(maxVal * frac, true),
  }));

  const xLabels =
    points.length >= 2
      ? [points[0], points[Math.floor(points.length / 2)], points[points.length - 1]]
      : [];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-4 text-xs">
          <span className="inline-flex items-center gap-1.5 font-medium text-[#161616]">
            <svg viewBox="0 0 18 6" className="h-1.5 w-4" aria-hidden="true">
              <line x1="0" y1="3" x2="18" y2="3" stroke="#161616" strokeWidth="2" />
            </svg>
            <span>Read</span>
            <span className="font-mono-gamja tabular-nums text-[#595959]">
              {latest ? (useIops ? `${compact(latest.read_iops)} ops/s` : `${byteText(latest.read_bps, true)}/s`) : '-'}
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5 font-medium text-[#595959]">
            <svg viewBox="0 0 18 6" className="h-1.5 w-4" aria-hidden="true">
              <line
                x1="0"
                y1="3"
                x2="18"
                y2="3"
                stroke="#737373"
                strokeWidth="2"
                strokeDasharray="4 3"
              />
            </svg>
            <span>Write</span>
            <span className="font-mono-gamja tabular-nums text-[#595959]">
              {latest ? (useIops ? `${compact(latest.write_iops)} ops/s` : `${byteText(latest.write_bps, true)}/s`) : '-'}
            </span>
          </span>
        </div>

        <Tabs value={range} onValueChange={(v) => setRange(v as '15m' | '1h' | '6h')}>
          <TabsList className="h-8">
            <TabsTrigger value="15m" className="px-2.5 text-[11px]">
              15m
            </TabsTrigger>
            <TabsTrigger value="1h" className="px-2.5 text-[11px]">
              1h
            </TabsTrigger>
            <TabsTrigger value="6h" className="px-2.5 text-[11px]">
              6h
            </TabsTrigger>
          </TabsList>
        </Tabs>
      </div>

      {points.length === 0 ? (
        <div className="flex h-44 items-center justify-center rounded-lg border border-dashed border-[#e7e7e7] bg-[#fafafa] text-xs text-[#666666]">
          No telemetry samples in {range} window
        </div>
      ) : (
        <svg viewBox={`0 0 ${w} ${h}`} className="h-44 w-full" role="img" aria-label="Read and Write throughput chart">
          {yTicks.map((tick, idx) => (
            <g key={idx}>
              <line
                x1={padL}
                y1={tick.y}
                x2={w - padR}
                y2={tick.y}
                stroke="#efefef"
                strokeWidth="1"
              />
              <text
                x={padL - 6}
                y={tick.y + 3}
                textAnchor="end"
                className="fill-[#666666] font-mono-gamja text-[9px]"
              >
                {tick.label}
              </text>
            </g>
          ))}
          {xLabels.map((pt, idx) => {
            const x =
              idx === 0
                ? padL
                : idx === 1
                  ? padL + plotW / 2
                  : padL + plotW;
            const anchor = idx === 0 ? 'start' : idx === 1 ? 'middle' : 'end';
            return (
              <text
                key={`${pt.ts_ms}-${idx}`}
                x={x}
                y={h - 6}
                textAnchor={anchor}
                className="fill-[#666666] font-mono-gamja text-[9px]"
              >
                {timeLabel(pt.ts_ms)}
              </text>
            );
          })}
          {writePath && (
            <path
              d={writePath}
              fill="none"
              stroke="#737373"
              strokeWidth="1.75"
              strokeDasharray="5 3"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
          {readPath && (
            <path
              d={readPath}
              fill="none"
              stroke="#161616"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
        </svg>
      )}
    </div>
  );
}

export function QosStackedPipe({ qos }: { qos: QosPipeStats }) {
  const total = Math.max(1, qos.p0 + qos.p1 + qos.p2);
  const p0W = (qos.p0 / total) * 320;
  const p1W = (qos.p1 / total) * 320;
  const p2W = Math.max(0, 320 - p0W - p1W);

  const p0Pct = percent(qos.p0, total);
  const p1Pct = percent(qos.p1, total);
  const p2Pct = percent(qos.p2, total);

  return (
    <div className="space-y-3">
      <svg viewBox="0 0 320 22" className="h-5.5 w-full rounded-md" role="img" aria-label="GJRPC01 3-tier QoS pipe">
        <rect x="0" y="2" width="320" height="18" rx="4" fill="#f3f3f3" />
        <rect x="0" y="2" width={p0W} height="18" rx="4" fill="#161616" />
        <rect x={p0W} y="2" width={p1W} height="18" fill="#525252" />
        <rect x={p0W + p1W} y="2" width={p2W} height="18" rx="3" fill="#a3a3a3" />
      </svg>

      <div className="grid grid-cols-3 gap-2 text-xs">
        <div className="rounded-lg border border-[#efefef] bg-[#fafafa] px-2.5 py-2">
          <div className="flex items-center gap-1.5 text-[11px] text-[#595959]">
            <span className="h-2 w-2 rounded-xs bg-[#161616]" />
            <span>P0 Control</span>
          </div>
          <div className="mt-1 font-mono-gamja text-sm font-semibold tabular-nums text-[#161616]">
            {compact(qos.p0)} <span className="text-[11px] font-normal text-[#595959]">({number(p0Pct, 0)}%)</span>
          </div>
        </div>
        <div className="rounded-lg border border-[#efefef] bg-[#fafafa] px-2.5 py-2">
          <div className="flex items-center gap-1.5 text-[11px] text-[#595959]">
            <span className="h-2 w-2 rounded-xs bg-[#525252]" />
            <span>P1 Data</span>
          </div>
          <div className="mt-1 font-mono-gamja text-sm font-semibold tabular-nums text-[#161616]">
            {compact(qos.p1)} <span className="text-[11px] font-normal text-[#595959]">({number(p1Pct, 0)}%)</span>
          </div>
        </div>
        <div className="rounded-lg border border-[#efefef] bg-[#fafafa] px-2.5 py-2">
          <div className="flex items-center gap-1.5 text-[11px] text-[#595959]">
            <span className="h-2 w-2 rounded-xs bg-[#a3a3a3]" />
            <span>P2 Bulk</span>
          </div>
          <div className="mt-1 font-mono-gamja text-sm font-semibold tabular-nums text-[#161616]">
            {compact(qos.p2)} <span className="text-[11px] font-normal text-[#595959]">({number(p2Pct, 0)}%)</span>
          </div>
        </div>
      </div>

      <div className="flex items-center justify-between border-t border-[#efefef] pt-2.5 text-xs">
        <span className="text-[#595959]">QUIC Transport Share</span>
        <span className="font-mono-gamja font-semibold tabular-nums text-[#161616]">
          {number(qos.quic_pct, 1)}%
        </span>
      </div>
      <div className="flex items-center justify-between text-xs">
        <span className="text-[#595959]">Credit Stalls</span>
        <span
          className={cn(
            'font-mono-gamja font-semibold tabular-nums',
            qos.credit_stalls > 0 ? 'text-[#b45309]' : 'text-[#161616]',
          )}
        >
          {number(qos.credit_stalls)}
        </span>
      </div>
    </div>
  );
}

function formatBucketEdge(bucketIdx: number): string {
  const ns = Math.pow(2, bucketIdx);
  if (ns < 1_000) return `${Math.round(ns)}ns`;
  if (ns < 1_000_000) return `${number(ns / 1_000, ns < 10_000 ? 1 : 0)}us`;
  if (ns < 1_000_000_000) return `${number(ns / 1_000_000, ns < 10_000_000 ? 1 : 0)}ms`;
  return `${number(ns / 1_000_000_000, 1)}s`;
}

function msToBucketIndex(ms: number): number {
  if (!Number.isFinite(ms) || ms <= 0) return 0;
  const ns = ms * 1_000_000;
  return Math.min(63, Math.max(0, Math.log2(ns)));
}

export function LatencyHistogramSvg({
  histogram,
  p50Ms,
  p99Ms,
}: {
  histogram: number[];
  p50Ms: number;
  p99Ms: number;
}) {
  const buckets = Array.from({ length: 64 }, (_, i) => histogram[i] ?? 0);
  const maxCount = Math.max(1, ...buckets);
  const totalSamples = buckets.reduce((acc, n) => acc + n, 0);

  const w = 512;
  const h = 152;
  const padT = 18;
  const padB = 22;
  const plotH = h - padT - padB;
  const barSlot = w / 64;

  const p50X = msToBucketIndex(p50Ms) * barSlot + barSlot / 2;
  const p99X = msToBucketIndex(p99Ms) * barSlot + barSlot / 2;

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1.5 font-mono-gamja tabular-nums text-[#161616]">
            <span className="h-2.5 w-0.5 bg-[#0f766e]" />
            p50 {latency(p50Ms)} ms
          </span>
          <span className="inline-flex items-center gap-1.5 font-mono-gamja tabular-nums text-[#161616]">
            <span className="h-2.5 w-0.5 bg-[#b91c1c]" />
            p99 {latency(p99Ms)} ms
          </span>
        </div>
        <span className="font-mono-gamja tabular-nums text-[#595959]">
          {compact(totalSamples)} samples / 64 buckets
        </span>
      </div>

      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="h-40 w-full"
        role="img"
        aria-label="64-bucket latency distribution histogram"
      >
        <line x1="0" y1={padT + plotH} x2={w} y2={padT + plotH} stroke="#e7e7e7" strokeWidth="1" />
        {buckets.map((count, idx) => {
          const barH = count > 0 ? Math.max(3, (count / maxCount) * plotH) : 1;
          const x = idx * barSlot + 1;
          const y = padT + plotH - barH;
          const fill =
            idx >= msToBucketIndex(p99Ms) && count > 0
              ? '#b91c1c'
              : count > 0
                ? '#161616'
                : '#efefef';
          return (
            <Tooltip key={idx}>
              <TooltipTrigger asChild>
                <rect
                  x={x}
                  y={y}
                  width={Math.max(2, barSlot - 2)}
                  height={barH}
                  rx="1"
                  fill={fill}
                  className="cursor-pointer transition-opacity hover:opacity-80"
                />
              </TooltipTrigger>
              <TooltipContent>
                <div className="font-mono-gamja tabular-nums">
                  <div>
                    Bucket #{idx} ({formatBucketEdge(idx)} - {formatBucketEdge(idx + 1)})
                  </div>
                  <div>{number(count)} ops</div>
                </div>
              </TooltipContent>
            </Tooltip>
          );
        })}

        {totalSamples > 0 && (
          <>
            <line
              x1={p50X}
              y1={padT - 4}
              x2={p50X}
              y2={padT + plotH}
              stroke="#0f766e"
              strokeWidth="1.5"
              strokeDasharray="3 2"
            />
            <text
              x={Math.min(w - 24, p50X + 3)}
              y={11}
              className="fill-[#0f766e] font-mono-gamja text-[9px] font-semibold"
            >
              p50
            </text>

            <line
              x1={p99X}
              y1={padT - 4}
              x2={p99X}
              y2={padT + plotH}
              stroke="#b91c1c"
              strokeWidth="1.5"
              strokeDasharray="3 2"
            />
            <text
              x={Math.min(w - 24, p99X + 3)}
              y={11}
              className="fill-[#b91c1c] font-mono-gamja text-[9px] font-semibold"
            >
              p99
            </text>
          </>
        )}

        <text x="2" y={h - 5} className="fill-[#666666] font-mono-gamja text-[9px]">
          1ns
        </text>
        <text x={w / 2} y={h - 5} textAnchor="middle" className="fill-[#666666] font-mono-gamja text-[9px]">
          1ms
        </text>
        <text x={w - 2} y={h - 5} textAnchor="end" className="fill-[#666666] font-mono-gamja text-[9px]">
          64-bucket log2(ns)
        </text>
      </svg>
    </div>
  );
}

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

export function CapacityWaterfallSvg({ waterfall }: { waterfall: CapacityWaterfall }) {
  const stages = [
    { label: 'Logical', value: waterfall.logical, fill: '#161616' },
    { label: 'FastCDC', value: waterfall.fastcdc, fill: '#404040' },
    { label: 'Zstd', value: waterfall.zstd, fill: '#737373' },
    { label: 'LRC(12,2,2) Physical', value: waterfall.physical, fill: '#0f766e' },
  ];
  const baseMax = Math.max(1, ...stages.map((s) => s.value));
  const reduction =
    waterfall.logical > 0 && waterfall.physical > 0
      ? `${number(waterfall.logical / waterfall.physical, 2)}x`
      : '-';

  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between text-xs">
        <span className="text-[#595959]">Data Reduction Pipeline</span>
        <span className="font-mono-gamja font-semibold tabular-nums text-[#161616]">
          Net {reduction}
        </span>
      </div>
      <div className="space-y-2">
        {stages.map((stage) => {
          const widthPx = Math.max(4, (stage.value / baseMax) * 260);
          return (
            <div key={stage.label} className="grid grid-cols-[126px_1fr_78px] items-center gap-2 text-xs">
              <span className="truncate text-[#595959]">{stage.label}</span>
              <svg viewBox="0 0 260 12" className="h-3 w-full" aria-hidden="true">
                <rect x="0" y="1" width="260" height="10" rx="3" fill="#f3f3f3" />
                <rect x="0" y="1" width={widthPx} height="10" rx="3" fill={stage.fill} />
              </svg>
              <span className="text-right font-mono-gamja tabular-nums text-[#161616]">
                {byteText(stage.value)}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function DonutRingGauge({
  label,
  percentValue,
  centerText,
  detailText,
  strokeColor = '#161616',
}: {
  label: string;
  percentValue: number;
  centerText: string;
  detailText: string;
  strokeColor?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(percentValue) ? percentValue : 0));
  const r = 36;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - clamped / 100);

  return (
    <div className="flex flex-col items-center rounded-lg border border-[#efefef] bg-[#fafafa] px-3 py-3 text-center">
      <svg viewBox="0 0 96 96" className="h-24 w-24" role="img" aria-label={label}>
        <circle cx="48" cy="48" r={r} fill="none" stroke="#e7e7e7" strokeWidth="8" />
        <circle
          cx="48"
          cy="48"
          r={r}
          fill="none"
          stroke={strokeColor}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={offset}
          transform="rotate(-90 48 48)"
        />
        <text
          x="48"
          y="52"
          textAnchor="middle"
          className="fill-[#161616] font-mono-gamja text-[13px] font-semibold"
        >
          {centerText}
        </text>
      </svg>
      <div className="mt-1.5 text-xs font-medium text-[#161616]">{label}</div>
      <div className="font-mono-gamja text-[11px] tabular-nums text-[#595959]">{detailText}</div>
    </div>
  );
}

export function WorkloadMixBar({ mix }: { mix: WorkloadMix }) {
  const items = [
    { label: 'S3', value: mix.s3, color: '#161616' },
    { label: 'Table', value: mix.table, color: '#0f766e' },
    { label: 'CSI', value: mix.csi, color: '#525252' },
    { label: 'OCI / NFS', value: mix.oci_nfs, color: '#a3a3a3' },
  ];
  const total = Math.max(1, items.reduce((acc, it) => acc + it.value, 0));

  let cursor = 0;
  const rects = items.map((it) => {
    const width = (it.value / total) * 320;
    const x = cursor;
    cursor += width;
    return { ...it, x, width };
  });

  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between text-xs">
        <span className="font-medium text-[#161616]">Workload Mix</span>
        <span className="font-mono-gamja tabular-nums text-[#595959]">
          {byteText(mix.s3 + mix.table + mix.csi + mix.oci_nfs)} total
        </span>
      </div>
      <svg viewBox="0 0 320 14" className="h-3.5 w-full rounded" role="img" aria-label="Workload mix stacked bar">
        <rect x="0" y="0" width="320" height="14" rx="4" fill="#f3f3f3" />
        {rects.map((r) => (
          <rect key={r.label} x={r.x} y="0" width={Math.max(0, r.width)} height="14" fill={r.color} />
        ))}
      </svg>
      <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
        {items.map((it) => {
          const pct = percent(it.value, total);
          return (
            <div key={it.label} className="flex items-center justify-between rounded-md border border-[#efefef] bg-[#fafafa] px-2.5 py-1.5">
              <span className="inline-flex items-center gap-1.5 text-[#595959]">
                <svg viewBox="0 0 8 8" className="h-2 w-2" aria-hidden="true">
                  <rect x="0" y="0" width="8" height="8" rx="2" fill={it.color} />
                </svg>
                {it.label}
              </span>
              <span className="font-mono-gamja tabular-nums font-medium text-[#161616]">
                {number(pct, 0)}%
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
