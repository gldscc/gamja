import type * as React from 'react';
import { SparklineSvg } from '@/components/admin/TelemetryCharts';
import { Card, CardContent } from '@/components/ui/card';
import { byteText, MISSING_VALUE, compact, latency, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import type { OverviewMetrics } from './overviewMetrics';

interface OverviewKpiCardProps {
  title: string;
  /** Internal mechanism behind the figure, shown as a muted suffix. */
  source?: string;
  /** `null` renders the card as "Not reported". */
  value: React.ReactNode | null;
  subtitle?: string;
  sparkValues?: number[];
  sparkAriaLabel?: string;
  strokeClass?: string;
  fillClass?: string;
}

function OverviewKpiCard({
  title,
  source,
  value,
  subtitle,
  sparkValues = [],
  sparkAriaLabel,
  strokeClass,
  fillClass,
}: OverviewKpiCardProps) {
  const reported = value !== null;
  return (
    <Card>
      <CardContent className="flex items-center justify-between gap-3 p-4">
        <div className="min-w-0">
          <div className="truncate text-xs font-medium text-muted">
            {title}
            {source && <span className="ml-1.5 font-normal text-subtle">{source}</span>}
          </div>
          <div
            className={cn(
              'mt-1 font-mono-gamja text-xl font-semibold tabular-nums',
              reported ? 'text-ink' : 'text-subtle',
            )}
          >
            {reported ? value : MISSING_VALUE}
          </div>
          <div className="mt-1 truncate font-mono-gamja text-2xs tabular-nums text-muted">
            {reported ? subtitle : t('state.not_reported')}
          </div>
        </div>
        {reported && sparkValues.length >= 2 && sparkAriaLabel && (
          <SparklineSvg
            values={sparkValues}
            strokeClass={strokeClass}
            fillClass={fillClass}
            ariaLabel={sparkAriaLabel}
          />
        )}
      </CardContent>
    </Card>
  );
}

function ratioText(ratio: number | null, label: string): string | null {
  return ratio !== null && Number.isFinite(ratio) ? `${number(ratio, 1)}x ${label}` : null;
}

function joinParts(parts: Array<string | null | false>): string {
  return parts.filter(Boolean).join(' · ');
}

export function OverviewKpiGrid({ metrics }: { metrics: OverviewMetrics }) {
  const m = metrics;

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
      <OverviewKpiCard
        title="Capacity used"
        value={m.usedCap !== null ? byteText(m.usedCap) : null}
        subtitle={joinParts([
          m.capPct !== null && m.totalCap !== null && `${number(m.capPct, 0)}% of ${byteText(m.totalCap)}`,
          ratioText(m.dedupRatio, 'dedup'),
          ratioText(m.compRatio, 'compression'),
        ])}
      />

      <OverviewKpiCard
        title="IOPS"
        value={
          m.totalIops !== null ? (
            <>
              {compact(m.totalIops)} <span className="text-xs font-normal text-muted">ops/s</span>
            </>
          ) : null
        }
        subtitle={`${compact(m.readIops)} read · ${compact(m.writeIops)} write`}
        sparkValues={m.iopsSpark}
        sparkAriaLabel="IOPS trend"
      />

      <OverviewKpiCard
        title="Throughput"
        value={m.totalBps !== null ? `${byteText(m.totalBps, true)}/s` : null}
        subtitle={`${byteText(m.readBps, true)}/s read · ${byteText(m.writeBps, true)}/s write`}
        sparkValues={m.bwSpark}
        sparkAriaLabel="Throughput trend"
      />

      <OverviewKpiCard
        title="p99 latency"
        source="GJRPC01"
        value={
          m.p99Ms !== null ? (
            <>
              {latency(m.p99Ms)} <span className="text-xs font-normal text-muted">ms</span>
            </>
          ) : null
        }
        subtitle={joinParts([
          m.p50Ms !== null && `p50 ${latency(m.p50Ms)} ms`,
          m.qos !== null && `${number(m.qos.quic_pct, 0)}% QUIC`,
        ])}
        sparkValues={m.latSpark}
        strokeClass="stroke-accent"
        fillClass="fill-accent/10"
        sparkAriaLabel="p99 latency trend"
      />

      <OverviewKpiCard
        title="Cache hit rate"
        source="S3-FIFO"
        value={m.s3HitRate !== null ? `${number(m.s3HitRate, 1)}%` : null}
        subtitle={m.memBudget !== null ? `${byteText(m.memBudget)} memory budget` : undefined}
      />

      <OverviewKpiCard
        title="Vector queries"
        value={compact(m.vecQueries)}
        subtitle={joinParts([
          'total served',
          m.vecRecall !== null && `recall@10 ${number(m.vecRecall * 100, 1)}%`,
        ])}
      />
    </div>
  );
}
