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
import { byteText, number } from '@/lib/format';
import type { OverviewMetrics } from './overviewMetrics';

export interface OverviewChartsGridProps {
  metrics: OverviewMetrics;
  quorumSize: number;
  onOpenDetail: (target: DetailTarget) => void;
}

export function OverviewChartsGrid({
  metrics,
  quorumSize,
  onOpenDetail,
}: OverviewChartsGridProps) {
  const {
    rwSeries,
    qos,
    histogram,
    p50Ms,
    p99Ms,
    heatmapSlots,
    waterfall,
    workloadMix,
    memPct,
    memUsed,
    memBudget,
    deltaOverlayPct,
    scrubPct,
  } = metrics;

  return (
    <>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Read vs Write Throughput</CardTitle>
          </CardHeader>
          <CardContent>
            <ReadWriteDualChart series={rwSeries} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>GJRPC01 3-Tier QoS Pipe</CardTitle>
          </CardHeader>
          <CardContent>
            <QosStackedPipe qos={qos} />
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>64-Bucket Latency Distribution</CardTitle>
          </CardHeader>
          <CardContent>
            <LatencyHistogramSvg histogram={histogram} p50Ms={p50Ms} p99Ms={p99Ms} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>64-Cell Micro-Store Heatmap</CardTitle>
          </CardHeader>
          <CardContent>
            <MicroStoreHeatmap
              slots={heatmapSlots}
              onSelectSlot={(device, nodeId) =>
                onOpenDetail({ kind: 'micro_store', device, nodeId })
              }
            />
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Capacity Reduction Waterfall</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <CapacityWaterfallSvg waterfall={waterfall} />
            <WorkloadMixBar mix={workloadMix} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Memory, Overlay & Durability Gauges</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <DonutRingGauge
                label="Elastic Memory"
                percentValue={memPct}
                centerText={`${number(memPct, 0)}%`}
                detailText={`${byteText(memUsed)} / ${byteText(memBudget)}`}
                strokeClass={memPct >= 85 ? 'stroke-danger' : 'stroke-ink'}
              />
              <DonutRingGauge
                label="Delta Overlay"
                percentValue={deltaOverlayPct}
                centerText={`${number(deltaOverlayPct, 1)}%`}
                detailText="Compaction pressure"
                strokeClass={deltaOverlayPct >= 80 ? 'stroke-warn' : 'stroke-accent'}
              />
              <DonutRingGauge
                label="Durability & Scrub"
                percentValue={scrubPct}
                centerText={`${number(scrubPct, 0)}%`}
                detailText={`Quorum ${quorumSize} · LRC`}
                strokeClass="stroke-accent"
              />
            </div>
          </CardContent>
        </Card>
      </div>
    </>
  );
}
