import { buildHeatmapSlots } from '@/components/admin/TelemetryCharts';
import type {
  CapacityWaterfall,
  ExtendedTelemetrySummary,
  QosPipeStats,
  ReadWritePoint,
  ReadWriteSeries,
  WorkloadMix,
} from '@/components/admin/types';
import { percent } from '@/lib/format';
import type {
  ClusterSnapshot,
  ClusterTelemetrySummary,
  Snapshot,
  TelemetrySample,
} from '@/lib/types';

export interface OverviewMetrics {
  totalCap: number;
  usedCap: number;
  capPct: number;
  compRatio: number | null;
  dedupRatio: number | null;
  logicalCap: number;
  readIops: number;
  writeIops: number;
  totalIops: number;
  readBps: number;
  writeBps: number;
  totalBps: number;
  p50Ms: number;
  p99Ms: number;
  qos: QosPipeStats;
  s3HitRate: number;
  memBudget: number;
  memUsed: number;
  memPct: number;
  vecQueries: number;
  vecRecall: number | null;
  rwSeries: ReadWriteSeries;
  iopsSpark: number[];
  bwSpark: number[];
  latSpark: number[];
  histogram: number[];
  heatmapSlots: ReturnType<typeof buildHeatmapSlots>;
  waterfall: CapacityWaterfall;
  deltaOverlayPct: number;
  scrubPct: number;
  workloadMix: WorkloadMix;
}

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
    const weight =
      i <= centerIdx + 3 ? Math.exp(-(dist * dist) / 6) : Math.exp(-Math.pow(i - tailIdx, 2) / 4) * 0.14;
    buckets[i] = Math.round(scale * weight);
  }
  return buckets;
}

function computeCapacityMetrics(
  snapshot: ClusterSnapshot,
  ext: ExtendedTelemetrySummary | null,
  nodeSnap: Snapshot | null,
) {
  const bandWaterfall = ext?.capacity_waterfall ?? snapshot.capacity_waterfall;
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

  const waterfall: CapacityWaterfall =
    bandWaterfall && bandWaterfall.logical > 0
      ? bandWaterfall
      : (() => {
          const baseLogical = Math.max(logicalCap, usedCap);
          const fastcdc = nodeSnap?.analysis?.unique_logical_bytes || Math.round(baseLogical * 0.72);
          const zstd = nodeSnap?.analysis?.stored_payload_bytes || Math.round(fastcdc * 0.64);
          const physical = usedCap || Math.round(zstd * 1.33);
          return { logical: baseLogical, fastcdc, zstd, physical };
        })();

  return { totalCap, usedCap, capPct, compRatio, dedupRatio, logicalCap, waterfall };
}

function computeThroughputAndLatency(
  snapshot: ClusterSnapshot,
  ext: ExtendedTelemetrySummary | null,
  nodeSnap: Snapshot | null,
) {
  const bandP99 = ext?.p99_ms ?? snapshot.p99_ms;
  const bandP50 = ext?.p50_ms ?? snapshot.p50_ms;
  const bandQos = ext?.qos_pipe ?? snapshot.qos_pipe;
  const bandRwSeries = ext?.read_write_series ?? snapshot.read_write_series;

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

  const rwSeries: ReadWriteSeries =
    bandRwSeries &&
    (bandRwSeries['15m'].length > 0 || bandRwSeries['1h'].length > 0 || bandRwSeries['6h'].length > 0)
      ? bandRwSeries
      : {
          '15m': mapSamplesToPoints(nodeSnap?.history ?? []),
          '1h': mapSamplesToPoints(nodeSnap?.history_hour ?? []),
          '6h': mapSamplesToPoints(nodeSnap?.history_six_hours ?? []),
        };

  return { readIops, writeIops, totalIops, readBps, writeBps, totalBps, p50Ms, p99Ms, qos, rwSeries };
}

function computeMemoryAndDurability(
  snapshot: ClusterSnapshot,
  ext: ExtendedTelemetrySummary | null,
  nodeSnap: Snapshot | null,
  usedCap: number,
) {
  const bandElastic = ext?.elastic_memory ?? snapshot.elastic_memory;
  const bandDeltaOverlayPct = ext?.delta_overlay_pressure_pct ?? snapshot.delta_overlay_pressure_pct;
  const bandScrubPct = ext?.scrub_pct ?? snapshot.scrub_pct;
  const bandWorkloadMix = ext?.workload_mix ?? snapshot.workload_mix;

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

  const workloadMix: WorkloadMix =
    bandWorkloadMix &&
    bandWorkloadMix.s3 + bandWorkloadMix.table + bandWorkloadMix.csi + bandWorkloadMix.oci_nfs > 0
      ? bandWorkloadMix
      : (() => {
          const summary = nodeSnap?.storage_usage_summary;
          return {
            s3: summary?.bucket_logical_bytes ?? 0,
            table: tm?.total_bytes ?? 0,
            csi: Math.max(
              0,
              usedCap - (summary?.bucket_logical_bytes ?? 0) - (tm?.total_bytes ?? 0),
            ),
            oci_nfs: (summary?.share_logical_bytes ?? 0) + (summary?.registry_logical_bytes ?? 0),
          };
        })();

  return {
    s3HitRate,
    memBudget,
    memUsed,
    memPct,
    vecQueries,
    vecRecall,
    deltaOverlayPct,
    scrubPct,
    workloadMix,
  };
}

export function computeOverviewMetrics(
  snapshot: ClusterSnapshot,
  telemetry: ClusterTelemetrySummary | null,
  nodeSnap: Snapshot | null,
): OverviewMetrics {
  const ext = telemetry as ExtendedTelemetrySummary | null;
  const capacity = computeCapacityMetrics(snapshot, ext, nodeSnap);
  const perf = computeThroughputAndLatency(snapshot, ext, nodeSnap);
  const mem = computeMemoryAndDurability(snapshot, ext, nodeSnap, capacity.usedCap);

  const pts15m = perf.rwSeries['15m'];
  const iopsSpark =
    pts15m.length >= 2
      ? pts15m.slice(-16).map((p) => p.read_iops + p.write_iops)
      : [perf.totalIops * 0.85, perf.totalIops * 0.92, perf.totalIops * 0.88, perf.totalIops];

  const bwSpark =
    pts15m.length >= 2
      ? pts15m.slice(-16).map((p) => p.read_bps + p.write_bps)
      : [perf.totalBps * 0.8, perf.totalBps * 0.95, perf.totalBps * 0.9, perf.totalBps];

  const hist = nodeSnap?.history ?? [];
  const latSpark =
    hist.length >= 2
      ? hist.slice(-16).map((h) => h.p99_ms ?? perf.p99Ms)
      : [perf.p99Ms * 0.95, perf.p99Ms * 1.05, perf.p99Ms * 0.98, perf.p99Ms];

  const bandHistogram = ext?.latency_histogram ?? snapshot.latency_histogram;
  const histogram =
    bandHistogram && bandHistogram.some((v) => v > 0)
      ? bandHistogram
      : buildFallbackHistogram(perf.p50Ms, perf.p99Ms, perf.totalIops);

  const bandMicroStores = ext?.micro_stores ?? snapshot.micro_stores;
  const heatmapSlots = buildHeatmapSlots(
    bandMicroStores ?? [],
    snapshot.agents,
    nodeSnap?.devices ?? [],
  );

  return {
    ...capacity,
    ...perf,
    ...mem,
    iopsSpark,
    bwSpark,
    latSpark,
    histogram,
    heatmapSlots,
  };
}
