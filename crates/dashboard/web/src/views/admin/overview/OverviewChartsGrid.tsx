import type * as React from 'react';
import {
  CapacityWaterfallSvg,
  DonutRingGauge,
  LatencyHistogramSvg,
  MicroStoreHeatmap,
  QosStackedPipe,
  ReadWriteDualChart,
  WorkloadMixBar,
} from '@/components/admin/TelemetryCharts';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { byteText, MISSING_VALUE, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import { NotReportedChart } from './NotReported';
import type { OverviewMetrics } from './overviewMetrics';

export interface OverviewChartsGridProps {
  metrics: OverviewMetrics;
  quorumSize: number;
  onOpenDetail: (target: DetailTarget) => void;
}

function ChartCard({
  title,
  source,
  className,
  children,
}: {
  title: string;
  /** Internal mechanism behind the chart, shown next to the title. */
  source?: string;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>
          {title}
          {source && <span className="ml-2 text-xs font-normal text-subtle">{source}</span>}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">{children}</CardContent>
    </Card>
  );
}

export function OverviewChartsGrid({ metrics, quorumSize, onOpenDetail }: OverviewChartsGridProps) {
  const m = metrics;
  const hasRwSeries =
    m.rwSeries['15m'].length > 0 || m.rwSeries['1h'].length > 0 || m.rwSeries['6h'].length > 0;
  const notReported = t('state.not_reported');

  return (
    <>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <ChartCard title="Throughput" source="read vs write" className="lg:col-span-2">
          {hasRwSeries ? <ReadWriteDualChart series={m.rwSeries} /> : <NotReportedChart />}
        </ChartCard>

        <ChartCard title="Request priority" source="GJRPC01 QoS lanes">
          {m.qos ? <QosStackedPipe qos={m.qos} /> : <NotReportedChart />}
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <ChartCard title="Latency distribution" source="64 log-scale buckets">
          {m.histogram ? (
            <LatencyHistogramSvg histogram={m.histogram} p50Ms={m.p50Ms} p99Ms={m.p99Ms} />
          ) : (
            <NotReportedChart />
          )}
        </ChartCard>

        <ChartCard title="Storage device load" source="micro-store heatmap">
          <MicroStoreHeatmap
            slots={m.heatmapSlots}
            onSelectSlot={(device, nodeId) => onOpenDetail({ kind: 'micro_store', device, nodeId })}
          />
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <ChartCard title="Space savings" source="dedup → compression → erasure coding">
          {m.waterfall ? <CapacityWaterfallSvg waterfall={m.waterfall} /> : <NotReportedChart />}
          {m.workloadMix && <WorkloadMixBar mix={m.workloadMix} />}
        </ChartCard>

        <ChartCard title="Memory & maintenance">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <DonutRingGauge
              label="Memory used"
              percentValue={m.memPct ?? 0}
              centerText={m.memPct !== null ? `${number(m.memPct, 0)}%` : MISSING_VALUE}
              detailText={
                m.memPct !== null ? `${byteText(m.memUsed)} / ${byteText(m.memBudget)}` : notReported
              }
              strokeClass={m.memPct !== null && m.memPct >= 85 ? 'stroke-danger' : 'stroke-ink'}
            />
            <DonutRingGauge
              label="Overlay pressure"
              percentValue={m.deltaOverlayPct ?? 0}
              centerText={m.deltaOverlayPct !== null ? `${number(m.deltaOverlayPct, 1)}%` : MISSING_VALUE}
              detailText={m.deltaOverlayPct !== null ? 'Compaction backlog' : notReported}
              strokeClass={
                m.deltaOverlayPct !== null && m.deltaOverlayPct >= 80 ? 'stroke-warn' : 'stroke-accent'
              }
            />
            <DonutRingGauge
              label="Scrub progress"
              percentValue={m.scrubPct ?? 0}
              centerText={m.scrubPct !== null ? `${number(m.scrubPct, 0)}%` : MISSING_VALUE}
              detailText={m.scrubPct !== null ? `Quorum ${quorumSize}` : notReported}
              strokeClass="stroke-accent"
            />
          </div>
        </ChartCard>
      </div>
    </>
  );
}
