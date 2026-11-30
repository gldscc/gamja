import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { compact, latency, number } from '@/lib/format';
import { formatBucketEdge, msToBucketIndex } from './svgScale';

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
