import type * as React from 'react';
import { SparklineSvg } from '@/components/admin/TelemetryCharts';
import { Card, CardContent } from '@/components/ui/card';
import { byteText, compact, latency, number } from '@/lib/format';
import { cn } from '@/lib/utils';
import type { OverviewMetrics } from './overviewMetrics';

interface OverviewKpiCardProps {
  title: string;
  value: React.ReactNode;
  subtitle: string;
  subtitleClassName?: string;
  sparkValues: number[];
  sparkAriaLabel: string;
  strokeClass?: string;
  fillClass?: string;
}

function OverviewKpiCard({
  title,
  value,
  subtitle,
  subtitleClassName,
  sparkValues,
  sparkAriaLabel,
  strokeClass,
  fillClass,
}: OverviewKpiCardProps) {
  return (
    <Card>
      <CardContent className="flex items-center justify-between gap-3 p-4">
        <div className="min-w-0">
          <div className="text-xs font-medium text-[#595959]">{title}</div>
          <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
            {value}
          </div>
          <div
            className={cn(
              'mt-1 font-mono-gamja text-[11px] tabular-nums text-[#595959]',
              subtitleClassName,
            )}
          >
            {subtitle}
          </div>
        </div>
        <SparklineSvg
          values={sparkValues}
          strokeClass={strokeClass}
          fillClass={fillClass}
          ariaLabel={sparkAriaLabel}
        />
      </CardContent>
    </Card>
  );
}

export function OverviewKpiGrid({ metrics }: { metrics: OverviewMetrics }) {
  const {
    usedCap,
    capPct,
    totalCap,
    dedupRatio,
    logicalCap,
    compRatio,
    totalIops,
    readIops,
    writeIops,
    iopsSpark,
    totalBps,
    readBps,
    writeBps,
    bwSpark,
    p99Ms,
    qos,
    latSpark,
    s3HitRate,
    memBudget,
    vecQueries,
    vecRecall,
  } = metrics;

  const bwSubtitle =
    readBps > 0 || writeBps > 0
      ? `${byteText(readBps, true)}/s R · ${byteText(writeBps, true)}/s W`
      : totalBps > 0
        ? `${byteText(totalBps, true)}/s Total`
        : `${byteText(readBps, true)}/s R · ${byteText(writeBps, true)}/s W`;

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
      <OverviewKpiCard
        title="Physical / Logical Capacity"
        value={byteText(usedCap)}
        subtitle={`${number(capPct, 0)}% / ${byteText(totalCap)} · ${dedupRatio ? `${number(dedupRatio, 1)}x dedup` : byteText(logicalCap)} · ${compRatio ? `${number(compRatio, 1)}x zstd` : 'Zstd'}`}
        subtitleClassName="truncate whitespace-nowrap"
        sparkValues={[capPct * 0.9, capPct * 0.94, capPct * 0.98, capPct]}
        sparkAriaLabel="Capacity trend"
      />

      <OverviewKpiCard
        title="Cluster IOPS"
        value={
          <>
            {compact(totalIops)} <span className="text-xs font-normal text-[#595959]">ops/s</span>
          </>
        }
        subtitle={`${compact(readIops)} Read · ${compact(writeIops)} Write`}
        sparkValues={iopsSpark}
        sparkAriaLabel="IOPS trend"
      />

      <OverviewKpiCard
        title="Cluster Bandwidth"
        value={`${byteText(totalBps, true)}/s`}
        subtitle={bwSubtitle}
        sparkValues={bwSpark}
        sparkAriaLabel="Bandwidth trend"
      />

      <OverviewKpiCard
        title="GJRPC01 p99 Latency"
        value={
          <>
            {latency(p99Ms)} <span className="text-xs font-normal text-[#595959]">ms</span>
          </>
        }
        subtitle={`P0/P1 ${compact(qos.p0)}/${compact(qos.p1)} · ${number(qos.quic_pct, 0)}% QUIC`}
        sparkValues={latSpark}
        strokeClass="stroke-[#0f766e]"
        fillClass="fill-[#0f766e]/10"
        sparkAriaLabel="GJRPC01 latency trend"
      />

      <OverviewKpiCard
        title="S3-FIFO Hit Rate"
        value={`${number(s3HitRate, 1)}%`}
        subtitle={`${byteText(memBudget)} RAM · 0ms GC`}
        sparkValues={[s3HitRate * 0.96, s3HitRate * 0.99, s3HitRate * 0.98, s3HitRate]}
        strokeClass="stroke-[#0f766e]"
        fillClass="fill-[#0f766e]/10"
        sparkAriaLabel="S3-FIFO hit rate trend"
      />

      <OverviewKpiCard
        title="Vector / Table QPS"
        value={compact(vecQueries)}
        subtitle={`p99 ${latency(p99Ms)} ms · R@10 ${vecRecall !== null ? `${number(vecRecall * 100, 1)}%` : '-'}`}
        sparkValues={[vecQueries * 0.85, vecQueries * 0.92, vecQueries * 0.97, vecQueries]}
        sparkAriaLabel="Vector and table QPS trend"
      />
    </div>
  );
}
