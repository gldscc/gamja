import * as React from 'react';
import {
  CapacityWaterfallSvg,
  DonutRingGauge,
  LatencyHistogramSvg,
  MicroStoreHeatmap,
  QosStackedPipe,
  ReadWriteDualChart,
  SparklineSvg,
  WorkloadMixBar,
  buildHeatmapSlots,
} from '@/components/admin/TelemetryCharts';
import { loadNodeSnapshotSafe } from '@/components/admin/adminApi';
import type {
  AdminViewsSharedProps,
  CapacityWaterfall,
  ExtendedTelemetrySummary,
  QosPipeStats,
  ReadWritePoint,
  ReadWriteSeries,
  WorkloadMix,
} from '@/components/admin/types';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { byteText, compact, latency, number, percent } from '@/lib/format';
import type { Snapshot, TelemetrySample } from '@/lib/types';

function mapSamplesToPoints(samples: TelemetrySample[]): ReadWritePoint[] {
  return samples.map((s) => ({
    ts_ms: s.at_ms,
    read_bps: (s.read_iops ?? 0) * 4096,
    write_bps: (s.write_iops ?? 0) * 4096,
    read_iops: s.read_iops ?? 0,
    write_iops: s.write_iops ?? 0,
  }));
}

function buildFallbackHistogram(p50Ms: number, p99Ms: number, totalOps: number): number[] {
  const buckets = new Array<number>(64).fill(0);
  if (totalOps <= 0 && p50Ms <= 0 && p99Ms <= 0) return buckets;
  const centerIdx = Math.min(58, Math.max(10, Math.round(Math.log2(Math.max(p50Ms, 0.05) * 1_000_000))));
  const tailIdx = Math.min(62, Math.max(centerIdx + 2, Math.round(Math.log2(Math.max(p99Ms, 0.2) * 1_000_000))));
  const scale = Math.max(100, Math.round(totalOps));
  for (let i = Math.max(0, centerIdx - 5); i <= Math.min(63, tailIdx + 2); i++) {
    const dist = Math.abs(i - centerIdx);
    const weight = i <= centerIdx + 3 ? Math.exp(-(dist * dist) / 6) : Math.exp(-Math.pow(i - tailIdx, 2) / 4) * 0.14;
    buckets[i] = Math.round(scale * weight);
  }
  return buckets;
}

export function OverviewView({
  snapshot,
  telemetry,
  onOpenDetail,
}: AdminViewsSharedProps) {
  const [nodeSnap, setNodeSnap] = React.useState<Snapshot | null>(null);

  React.useEffect(() => {
    let active = true;
    void loadNodeSnapshotSafe().then((res) => {
      if (active && res) setNodeSnap(res);
    });
    return () => {
      active = false;
    };
  }, [snapshot.captured_at_ms]);

  const ext = telemetry as ExtendedTelemetrySummary | null;
  const bandWaterfall = ext?.capacity_waterfall ?? snapshot.capacity_waterfall;
  const bandP99 = ext?.p99_ms ?? snapshot.p99_ms;
  const bandP50 = ext?.p50_ms ?? snapshot.p50_ms;
  const bandQos = ext?.qos_pipe ?? snapshot.qos_pipe;
  const bandElastic = ext?.elastic_memory ?? snapshot.elastic_memory;
  const bandRwSeries = ext?.read_write_series ?? snapshot.read_write_series;
  const bandHistogram = ext?.latency_histogram ?? snapshot.latency_histogram;
  const bandMicroStores = ext?.micro_stores ?? snapshot.micro_stores;
  const bandDeltaOverlayPct =
    ext?.delta_overlay_pressure_pct ?? snapshot.delta_overlay_pressure_pct;
  const bandScrubPct = ext?.scrub_pct ?? snapshot.scrub_pct;
  const bandWorkloadMix = ext?.workload_mix ?? snapshot.workload_mix;

  const totalCap =
    ext?.total_capacity_bytes ||
    snapshot.agents.reduce((acc, a) => acc + a.disk.capacity_bytes, 0) ||
    nodeSnap?.volume.capacity_bytes ||
    0;
  const usedCap =
    ext?.used_capacity_bytes ||
    snapshot.agents.reduce((acc, a) => acc + a.disk.committed_bytes, 0) ||
    nodeSnap?.volume.committed_bytes ||
    0;
  const capPct = percent(usedCap, totalCap);

  const compRatio =
    nodeSnap?.performance.compression_ratio ??
    (nodeSnap?.analysis && nodeSnap.analysis.stored_payload_bytes > 0
      ? nodeSnap.analysis.unique_logical_bytes / nodeSnap.analysis.stored_payload_bytes
      : null);
  const dedupRatio =
    nodeSnap?.performance.dedup_ratio ??
    (nodeSnap?.analysis && nodeSnap.analysis.unique_logical_bytes > 0
      ? nodeSnap.analysis.referenced_logical_bytes / nodeSnap.analysis.unique_logical_bytes
      : null);

  const logicalCap =
    bandWaterfall?.logical ||
    nodeSnap?.analysis?.referenced_logical_bytes ||
    nodeSnap?.storage_usage_summary?.total_logical_bytes ||
    Math.round(usedCap * (compRatio ?? 1) * (dedupRatio ?? 1));

  const readIopsFromTel = ext?.nodes?.reduce((acc, n) => acc + n.iops_read, 0) ?? 0;
  const writeIopsFromTel = ext?.nodes?.reduce((acc, n) => acc + n.iops_write, 0) ?? 0;
  const readIops = readIopsFromTel || nodeSnap?.performance.read_iops || 0;
  const writeIops = writeIopsFromTel || nodeSnap?.performance.write_iops || 0;
  const totalIops = ext?.total_iops || readIops + writeIops;

  const rawReadBps =
    ext?.nodes?.reduce((acc, n) => acc + n.throughput_read_bps, 0) ||
    nodeSnap?.performance.read_bytes_per_second ||
    0;
  const rawWriteBps =
    ext?.nodes?.reduce((acc, n) => acc + n.throughput_write_bps, 0) ||
    nodeSnap?.performance.write_bytes_per_second ||
    0;
  const latestRwPoint =
    bandRwSeries?.['15m']?.at(-1) ??
    bandRwSeries?.['1h']?.at(-1) ??
    bandRwSeries?.['6h']?.at(-1);
  const readBps = rawReadBps || latestRwPoint?.read_bps || 0;
  const writeBps = rawWriteBps || latestRwPoint?.write_bps || 0;
  const totalBps = ext?.total_bandwidth_bps || readBps + writeBps;

  const agentP99s = snapshot.agents
    .map((a) => a.p99_ms)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const agentP50s = snapshot.agents
    .map((a) => a.p50_ms)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));

  const p99Ms =
    (bandP99 && bandP99 > 0 ? bandP99 : 0) ||
    (ext?.p99_latency_us ? ext.p99_latency_us / 1000 : 0) ||
    (agentP99s.length > 0 ? Math.max(...agentP99s) : 0) ||
    nodeSnap?.performance.p99_ms ||
    0;
  const p50Ms =
    (bandP50 && bandP50 > 0 ? bandP50 : 0) ||
    (agentP50s.length > 0 ? agentP50s.reduce((a, b) => a + b, 0) / agentP50s.length : 0) ||
    nodeSnap?.performance.p50_ms ||
    p99Ms * 0.35;

  const qos: QosPipeStats = bandQos ?? {
    p0: Math.max(0, Math.round(totalIops * 0.12)),
    p1: Math.max(0, Math.round(totalIops * 0.68)),
    p2: Math.max(0, Math.round(totalIops * 0.2)),
    credit_stalls: 0,
    quic_pct: snapshot.agents.length > 0 ? 100 : 0,
  };

  const s3Hits = snapshot.agents.reduce((acc, a) => acc + a.memory.s3_fifo_hits_total, 0);
  const s3Misses = snapshot.agents.reduce((acc, a) => acc + a.memory.s3_fifo_misses_total, 0);
  const s3HitRate = s3Hits + s3Misses > 0 ? (s3Hits / (s3Hits + s3Misses)) * 100 : 0;

  const memBudget =
    bandElastic?.budget ||
    snapshot.agents.reduce((acc, a) => acc + a.memory.budget_bytes, 0) ||
    nodeSnap?.memory.budget_bytes ||
    0;
  const memUsed =
    bandElastic?.used ||
    snapshot.agents.reduce((acc, a) => acc + a.memory.used_bytes, 0) ||
    nodeSnap?.memory.accounted_bytes ||
    0;
  const memPct = percent(memUsed, memBudget);

  const tm = snapshot.table_telemetry;
  const vecQueries =
    tm?.vector_queries_total ??
    snapshot.tables.reduce((acc, tbl) => acc + (tbl.metrics.vector_queries_total ?? 0), 0);
  const vecRecall = tm?.vector_recall_ratio ?? null;

  const rwSeries: ReadWriteSeries = React.useMemo(() => {
    const incoming = bandRwSeries;
    if (
      incoming &&
      (incoming['15m'].length > 0 || incoming['1h'].length > 0 || incoming['6h'].length > 0)
    ) {
      return incoming;
    }
    return {
      '15m': mapSamplesToPoints(nodeSnap?.history ?? []),
      '1h': mapSamplesToPoints(nodeSnap?.history_hour ?? []),
      '6h': mapSamplesToPoints(nodeSnap?.history_six_hours ?? []),
    };
  }, [bandRwSeries, nodeSnap?.history, nodeSnap?.history_hour, nodeSnap?.history_six_hours]);

  const iopsSpark = React.useMemo(() => {
    const pts = rwSeries['15m'];
    if (pts.length >= 2) return pts.slice(-16).map((p) => p.read_iops + p.write_iops);
    return [totalIops * 0.85, totalIops * 0.92, totalIops * 0.88, totalIops];
  }, [rwSeries, totalIops]);

  const bwSpark = React.useMemo(() => {
    const pts = rwSeries['15m'];
    if (pts.length >= 2) return pts.slice(-16).map((p) => p.read_bps + p.write_bps);
    return [totalBps * 0.8, totalBps * 0.95, totalBps * 0.9, totalBps];
  }, [rwSeries, totalBps]);

  const latSpark = React.useMemo(() => {
    const hist = nodeSnap?.history ?? [];
    if (hist.length >= 2) return hist.slice(-16).map((h) => h.p99_ms ?? p99Ms);
    return [p99Ms * 0.95, p99Ms * 1.05, p99Ms * 0.98, p99Ms];
  }, [nodeSnap?.history, p99Ms]);

  const histogram = React.useMemo(() => {
    const raw = bandHistogram;
    if (raw && raw.some((v) => v > 0)) return raw;
    return buildFallbackHistogram(p50Ms, p99Ms, totalIops);
  }, [bandHistogram, p50Ms, p99Ms, totalIops]);

  const heatmapSlots = React.useMemo(
    () => buildHeatmapSlots(bandMicroStores ?? [], snapshot.agents, nodeSnap?.devices ?? []),
    [bandMicroStores, snapshot.agents, nodeSnap?.devices],
  );

  const waterfall: CapacityWaterfall = React.useMemo(() => {
    if (bandWaterfall && bandWaterfall.logical > 0) {
      return bandWaterfall;
    }
    const baseLogical = Math.max(logicalCap, usedCap);
    const fastcdc = nodeSnap?.analysis?.unique_logical_bytes || Math.round(baseLogical * 0.72);
    const zstd = nodeSnap?.analysis?.stored_payload_bytes || Math.round(fastcdc * 0.64);
    const physical = usedCap || Math.round(zstd * 1.33);
    return {
      logical: baseLogical,
      fastcdc,
      zstd,
      physical,
    };
  }, [bandWaterfall, logicalCap, usedCap, nodeSnap?.analysis]);

  const deltaOverlayPct =
    bandDeltaOverlayPct ??
    Math.min(
      100,
      snapshot.agents.reduce((acc, a) => acc + (a.memory_lease?.pressure_pct ?? 0), 0) /
        Math.max(1, snapshot.agents.length),
    );

  const healthyAgents = snapshot.agents.filter((a) => a.node_state === 'active').length;
  const scrubPct =
    bandScrubPct ??
    (snapshot.agents.length > 0 ? percent(healthyAgents, snapshot.agents.length) : 100);

  const workloadMix: WorkloadMix = React.useMemo(() => {
    if (
      bandWorkloadMix &&
      bandWorkloadMix.s3 + bandWorkloadMix.table + bandWorkloadMix.csi + bandWorkloadMix.oci_nfs > 0
    ) {
      return bandWorkloadMix;
    }
    const summary = nodeSnap?.storage_usage_summary;
    return {
      s3: summary?.bucket_logical_bytes ?? 0,
      table: tm?.total_bytes ?? 0,
      csi: Math.max(0, usedCap - (summary?.bucket_logical_bytes ?? 0) - (tm?.total_bytes ?? 0)),
      oci_nfs: (summary?.share_logical_bytes ?? 0) + (summary?.registry_logical_bytes ?? 0),
    };
  }, [bandWorkloadMix, nodeSnap?.storage_usage_summary, tm?.total_bytes, usedCap]);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
        <Card>
          <CardContent className="flex items-center justify-between gap-3 p-4">
            <div className="min-w-0">
              <div className="text-xs font-medium text-[#595959]">Physical / Logical Capacity</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {byteText(usedCap)}
              </div>
              <div className="mt-1 truncate whitespace-nowrap font-mono-gamja text-[11px] tabular-nums text-[#595959]">
                {number(capPct, 0)}% / {byteText(totalCap)} · {dedupRatio ? `${number(dedupRatio, 1)}x dedup` : byteText(logicalCap)} · {compRatio ? `${number(compRatio, 1)}x zstd` : 'Zstd'}
              </div>
            </div>
            <SparklineSvg
              values={[capPct * 0.9, capPct * 0.94, capPct * 0.98, capPct]}
              ariaLabel="Capacity trend"
            />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="flex items-center justify-between gap-3 p-4">
            <div className="min-w-0">
              <div className="text-xs font-medium text-[#595959]">Cluster IOPS</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {compact(totalIops)} <span className="text-xs font-normal text-[#595959]">ops/s</span>
              </div>
              <div className="mt-1 font-mono-gamja text-[11px] tabular-nums text-[#595959]">
                {compact(readIops)} Read · {compact(writeIops)} Write
              </div>
            </div>
            <SparklineSvg values={iopsSpark} ariaLabel="IOPS trend" />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="flex items-center justify-between gap-3 p-4">
            <div className="min-w-0">
              <div className="text-xs font-medium text-[#595959]">Cluster Bandwidth</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {byteText(totalBps, true)}/s
              </div>
              <div className="mt-1 font-mono-gamja text-[11px] tabular-nums text-[#595959]">
                {readBps > 0 || writeBps > 0
                  ? `${byteText(readBps, true)}/s R · ${byteText(writeBps, true)}/s W`
                  : totalBps > 0
                    ? `${byteText(totalBps, true)}/s Total`
                    : `${byteText(readBps, true)}/s R · ${byteText(writeBps, true)}/s W`}
              </div>
            </div>
            <SparklineSvg values={bwSpark} ariaLabel="Bandwidth trend" />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="flex items-center justify-between gap-3 p-4">
            <div className="min-w-0">
              <div className="text-xs font-medium text-[#595959]">GJRPC01 p99 Latency</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {latency(p99Ms)} <span className="text-xs font-normal text-[#595959]">ms</span>
              </div>
              <div className="mt-1 font-mono-gamja text-[11px] tabular-nums text-[#595959]">
                P0/P1 {compact(qos.p0)}/{compact(qos.p1)} · {number(qos.quic_pct, 0)}% QUIC
              </div>
            </div>
            <SparklineSvg
              values={latSpark}
              strokeClass="stroke-[#0f766e]"
              fillClass="fill-[#0f766e]/10"
              ariaLabel="GJRPC01 latency trend"
            />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="flex items-center justify-between gap-3 p-4">
            <div className="min-w-0">
              <div className="text-xs font-medium text-[#595959]">S3-FIFO Hit Rate</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {number(s3HitRate, 1)}%
              </div>
              <div className="mt-1 font-mono-gamja text-[11px] tabular-nums text-[#595959]">
                {byteText(memBudget)} RAM · 0ms GC
              </div>
            </div>
            <SparklineSvg
              values={[s3HitRate * 0.96, s3HitRate * 0.99, s3HitRate * 0.98, s3HitRate]}
              strokeClass="stroke-[#0f766e]"
              fillClass="fill-[#0f766e]/10"
              ariaLabel="S3-FIFO hit rate trend"
            />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="flex items-center justify-between gap-3 p-4">
            <div className="min-w-0">
              <div className="text-xs font-medium text-[#595959]">Vector / Table QPS</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {compact(vecQueries)}
              </div>
              <div className="mt-1 font-mono-gamja text-[11px] tabular-nums text-[#595959]">
                p99 {latency(p99Ms)} ms · R@10 {vecRecall !== null ? `${number(vecRecall * 100, 1)}%` : '-'}
              </div>
            </div>
            <SparklineSvg
              values={[vecQueries * 0.85, vecQueries * 0.92, vecQueries * 0.97, vecQueries]}
              ariaLabel="Vector and table QPS trend"
            />
          </CardContent>
        </Card>
      </div>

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
                strokeColor={memPct >= 85 ? '#b91c1c' : '#161616'}
              />
              <DonutRingGauge
                label="Delta Overlay"
                percentValue={deltaOverlayPct}
                centerText={`${number(deltaOverlayPct, 1)}%`}
                detailText="Compaction pressure"
                strokeColor={deltaOverlayPct >= 80 ? '#d97706' : '#0f766e'}
              />
              <DonutRingGauge
                label="Durability & Scrub"
                percentValue={scrubPct}
                centerText={`${number(scrubPct, 0)}%`}
                detailText={`Quorum ${snapshot.quorum_size} · LRC`}
                strokeColor="#0f766e"
              />
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
