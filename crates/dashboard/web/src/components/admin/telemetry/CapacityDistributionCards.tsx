import { byteText, number, percent } from '@/lib/format';
import type { CapacityWaterfall, WorkloadMix } from '../types';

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
