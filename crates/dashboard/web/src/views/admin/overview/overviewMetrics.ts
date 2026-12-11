import { buildHeatmapSlots } from '@/components/admin/TelemetryCharts';
import type {
  ReadWriteChartPoint,
  ReadWriteChartSeries,
} from '@/components/admin/telemetry/ReadWriteDualChart';
import type {
  CapacityWaterfall,
  ExtendedTelemetrySummary,
  QosPipeStats,
  WorkloadMix,
} from '@/components/admin/types';
import { percent } from '@/lib/format';
import type {
  ClusterSnapshot,
  ClusterTelemetrySummary,
  Snapshot,
  TelemetrySample,
} from '@/lib/types';

/**
 * Overview figures derived only from measured sources. A value that no source
 * reports is `null` (or an empty series) and the view renders it as "Not reported";
 * nothing here is estimated or synthesized. Fallbacks only choose between real
 * sources (telemetry bands → cluster telemetry → agents → node snapshot).
 */
export interface OverviewMetrics {
  totalCap: number | null;
  usedCap: number | null;
  capPct: number | null;
  compRatio: number | null;
  dedupRatio: number | null;
  logicalCap: number | null;
  readIops: number | null;
  writeIops: number | null;
  totalIops: number | null;
  readBps: number | null;
  writeBps: number | null;
  totalBps: number | null;
  p50Ms: number | null;
  p99Ms: number | null;
  qos: QosPipeStats | null;
  s3HitRate: number | null;
  memBudget: number | null;
  memUsed: number | null;
  memPct: number | null;
  vecQueries: number;
  vecRecall: number | null;
  rwSeries: ReadWriteChartSeries;
  /** Recent measured points only; empty when fewer than two samples exist. */
  iopsSpark: number[];
  bwSpark: number[];
  latSpark: number[];
  histogram: number[] | null;
  heatmapSlots: ReturnType<typeof buildHeatmapSlots>;
  waterfall: CapacityWaterfall | null;
  deltaOverlayPct: number | null;
  scrubPct: number | null;
  workloadMix: WorkloadMix | null;
}

const SPARK_POINTS = 16;

function isPositive(v: number | null | undefined): v is number {
  return typeof v === 'number' && Number.isFinite(v) && v > 0;
}

function isFiniteNonNegative(v: number | null | undefined): v is number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

function hasIopsMeasurement(sample: TelemetrySample): boolean {
  return isFiniteNonNegative(sample.read_iops) || isFiniteNonNegative(sample.write_iops);
}

function latestIopsSample(samples: TelemetrySample[] = []): TelemetrySample | undefined {
  for (let i = samples.length - 1; i >= 0; i--) {
    if (hasIopsMeasurement(samples[i])) return samples[i];
  }
  return undefined;
}

function mapSamplesToPoints(samples: TelemetrySample[]): ReadWriteChartPoint[] {
  return samples
    .filter(hasIopsMeasurement)
    .map((s) => ({
      ts_ms: s.at_ms,
      read_bps: null,
      write_bps: null,
      read_iops: isFiniteNonNegative(s.read_iops) ? s.read_iops : 0,
      write_iops: isFiniteNonNegative(s.write_iops) ? s.write_iops : 0,
    }));
}

/** First strictly positive candidate (denominators, latency), or `null` when unavailable. */
function firstPositive(...candidates: Array<number | null | undefined>): number | null {
  for (const v of candidates) {
    if (isPositive(v)) return v;
  }
  return null;
}

/** First finite non-negative measurement (preserving `0`), or `null` when all sources are absent. */
function firstFiniteNonNegative(...candidates: Array<number | null | undefined>): number | null {
  for (const v of candidates) {
    if (isFiniteNonNegative(v)) return v === 0 ? 0 : v;
  }
  return null;
}

/** Prefer a complete directional total over an incomplete wire rollup. */
function totalRate(
  read: number | null,
  write: number | null,
  rollup: number | undefined,
): number | null {
  const combined = read !== null || write !== null ? (read ?? 0) + (write ?? 0) : null;
  return firstFiniteNonNegative(
    read !== null && write !== null ? combined : null,
    firstPositive(rollup),
    combined,
  );
}

function sumOrNull<T>(
  items: readonly T[] | undefined,
  pick: (item: T) => number | null | undefined,
): number | null {
  if (!items || items.length === 0) return null;
  let total = 0;
  let count = 0;
  for (const item of items) {
    const v = pick(item);
    if (isFiniteNonNegative(v)) {
      total += v;
      count += 1;
    }
  }
  return count > 0 && Number.isFinite(total) ? total : null;
}

/** A sparkline needs at least two points in its bounded window. */
function spark(values: number[]): number[] {
  return values.length >= 2 ? values : [];
}

function computeCapacityMetrics(
  snapshot: ClusterSnapshot,
  ext: ExtendedTelemetrySummary | null,
  nodeSnap: Snapshot | null,
) {
  const bandWaterfall = ext?.capacity_waterfall ?? snapshot.capacity_waterfall;
  const agentTotalCap = sumOrNull(snapshot.agents, (a) => a.disk.capacity_bytes);
  const totalCap = firstPositive(
    ext?.total_capacity_bytes,
    agentTotalCap,
    nodeSnap?.volume.capacity_bytes,
  );
  // Used capacity is paired with sources that report positive total capacity; measured 0 is preserved.
  const usedCap =
    totalCap === null
      ? null
      : firstFiniteNonNegative(
          isPositive(ext?.total_capacity_bytes) ? ext?.used_capacity_bytes : null,
          isPositive(agentTotalCap)
            ? sumOrNull(snapshot.agents, (a) => a.disk.committed_bytes)
            : null,
          isPositive(nodeSnap?.volume.capacity_bytes) ? nodeSnap?.volume.committed_bytes : null,
        );
  const capPct = totalCap !== null && usedCap !== null ? percent(usedCap, totalCap) : null;

  const analysis = nodeSnap?.analysis;
  const compRatio =
    nodeSnap?.performance.compression_ratio ??
    (analysis && analysis.stored_payload_bytes > 0
      ? analysis.unique_logical_bytes / analysis.stored_payload_bytes
      : null);
  const dedupRatio =
    nodeSnap?.performance.dedup_ratio ??
    (analysis && analysis.unique_logical_bytes > 0
      ? analysis.referenced_logical_bytes / analysis.unique_logical_bytes
      : null);

  const logicalCap = firstPositive(
    bandWaterfall?.logical,
    analysis?.referenced_logical_bytes,
    nodeSnap?.storage_usage_summary?.total_logical_bytes,
  );

  let waterfall: CapacityWaterfall | null = null;
  if (bandWaterfall && bandWaterfall.logical > 0) {
    waterfall = bandWaterfall;
  } else if (
    analysis &&
    analysis.referenced_logical_bytes > 0 &&
    analysis.unique_logical_bytes > 0 &&
    analysis.stored_payload_bytes > 0 &&
    usedCap !== null &&
    usedCap > 0
  ) {
    waterfall = {
      logical: analysis.referenced_logical_bytes,
      fastcdc: analysis.unique_logical_bytes,
      zstd: analysis.stored_payload_bytes,
      physical: usedCap,
    };
  }

  return { totalCap, usedCap, capPct, compRatio, dedupRatio, logicalCap, waterfall };
}

function computeThroughputAndLatency(
  snapshot: ClusterSnapshot,
  ext: ExtendedTelemetrySummary | null,
  nodeSnap: Snapshot | null,
) {
  const bandP99 = ext?.p99_ms ?? snapshot.p99_ms;
  const bandP50 = ext?.p50_ms ?? snapshot.p50_ms;
  const bandRwSeries = [ext?.read_write_series, snapshot.read_write_series].find(
    (series) =>
      series &&
      (series['15m'].length > 0 || series['1h'].length > 0 || series['6h'].length > 0),
  );

  const rwSeries: ReadWriteChartSeries = bandRwSeries ?? {
    '15m': mapSamplesToPoints(nodeSnap?.history ?? []),
    '1h': mapSamplesToPoints(nodeSnap?.history_hour ?? []),
    '6h': mapSamplesToPoints(nodeSnap?.history_six_hours ?? []),
  };
  const latestRwPoint =
    bandRwSeries?.['15m'].at(-1) ?? bandRwSeries?.['1h'].at(-1) ?? bandRwSeries?.['6h'].at(-1);
  // Keep the original nullable measurements for KPI selection: chart points fill missing IOPS
  // directions with zero for plotting, but that does not make them measured idle rates.
  const latestHistorySample =
    latestRwPoint === undefined
      ? (latestIopsSample(nodeSnap?.history) ??
        latestIopsSample(nodeSnap?.history_hour) ??
        latestIopsSample(nodeSnap?.history_six_hours))
      : undefined;

  // Rollup rate fields are non-nullable on the wire. Both the provider-derived
  // summary and the controller can populate zeros without measuring those rates.
  // Neither node presence nor unrelated samples establish rate availability.
  // Only non-default rollup rates are candidates; nullable snapshot performance
  // and reported time-series points can also supply measured zero rates.
  const readIops = firstFiniteNonNegative(
    firstPositive(sumOrNull(ext?.nodes, (n) => n.iops_read)),
    nodeSnap?.performance.read_iops,
    latestRwPoint?.read_iops,
    latestHistorySample?.read_iops,
  );
  const writeIops = firstFiniteNonNegative(
    firstPositive(sumOrNull(ext?.nodes, (n) => n.iops_write)),
    nodeSnap?.performance.write_iops,
    latestRwPoint?.write_iops,
    latestHistorySample?.write_iops,
  );
  // Totals must include the selected directional fallbacks, not the incomplete
  // wire rollup (e.g. controller write IOPS with a default-zero read rate).
  const totalIops = totalRate(readIops, writeIops, ext?.total_iops);

  const readBps = firstFiniteNonNegative(
    firstPositive(sumOrNull(ext?.nodes, (n) => n.throughput_read_bps)),
    nodeSnap?.performance.read_bytes_per_second,
    latestRwPoint?.read_bps,
  );
  const writeBps = firstFiniteNonNegative(
    firstPositive(sumOrNull(ext?.nodes, (n) => n.throughput_write_bps)),
    nodeSnap?.performance.write_bytes_per_second,
    latestRwPoint?.write_bps,
  );
  const totalBps = totalRate(readBps, writeBps, ext?.total_bandwidth_bps);

  const agentP99s = snapshot.agents.map((a) => a.p99_ms).filter(isPositive);
  const agentP50s = snapshot.agents.map((a) => a.p50_ms).filter(isPositive);

  const p99Ms = firstPositive(
    bandP99,
    ext?.p99_latency_us ? ext.p99_latency_us / 1000 : null,
    agentP99s.length > 0 ? Math.max(...agentP99s) : null,
    nodeSnap?.performance.p99_ms,
  );
  const p50Ms = firstPositive(
    bandP50,
    agentP50s.length > 0 ? agentP50s.reduce((a, b) => a + b, 0) / agentP50s.length : null,
    nodeSnap?.performance.p50_ms,
  );

  const qos: QosPipeStats | null = ext?.qos_pipe ?? snapshot.qos_pipe ?? null;

  return {
    readIops,
    writeIops,
    totalIops,
    readBps,
    writeBps,
    totalBps,
    p50Ms,
    p99Ms,
    qos,
    rwSeries,
  };
}

function computeMemoryAndMaintenance(
  snapshot: ClusterSnapshot,
  ext: ExtendedTelemetrySummary | null,
  nodeSnap: Snapshot | null,
) {
  const bandElastic = ext?.elastic_memory ?? snapshot.elastic_memory;
  const bandWorkloadMix = ext?.workload_mix ?? snapshot.workload_mix;

  const s3Hits = snapshot.agents.reduce((acc, a) => acc + a.memory.s3_fifo_hits_total, 0);
  const s3Misses = snapshot.agents.reduce((acc, a) => acc + a.memory.s3_fifo_misses_total, 0);
  const s3HitRate = s3Hits + s3Misses > 0 ? (s3Hits / (s3Hits + s3Misses)) * 100 : null;

  const agentMemBudget = sumOrNull(snapshot.agents, (a) => a.memory.budget_bytes);
  const memBudget = firstPositive(
    bandElastic?.budget,
    agentMemBudget,
    nodeSnap?.memory.budget_bytes,
  );
  const memUsed =
    memBudget === null
      ? null
      : firstFiniteNonNegative(
          isPositive(bandElastic?.budget) ? bandElastic?.used : null,
          isPositive(agentMemBudget)
            ? sumOrNull(snapshot.agents, (a) => a.memory.used_bytes)
            : null,
          isPositive(nodeSnap?.memory.budget_bytes) ? nodeSnap?.memory.accounted_bytes : null,
        );
  const memPct = memBudget !== null && memUsed !== null ? percent(memUsed, memBudget) : null;

  const tm = snapshot.table_telemetry;
  const vecQueries =
    tm?.vector_queries_total ??
    snapshot.tables.reduce((acc, tbl) => acc + (tbl.metrics.vector_queries_total ?? 0), 0);
  const vecRecall = tm?.vector_recall_ratio ?? null;

  const leasePressures = snapshot.agents
    .map((a) => a.memory_lease?.pressure_pct)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const deltaOverlayPct =
    ext?.delta_overlay_pressure_pct ??
    snapshot.delta_overlay_pressure_pct ??
    (leasePressures.length > 0
      ? Math.min(100, leasePressures.reduce((a, b) => a + b, 0) / leasePressures.length)
      : null);

  const scrubPct = ext?.scrub_pct ?? snapshot.scrub_pct ?? null;

  const workloadMix: WorkloadMix | null =
    bandWorkloadMix &&
    bandWorkloadMix.s3 + bandWorkloadMix.table + bandWorkloadMix.csi + bandWorkloadMix.oci_nfs > 0
      ? bandWorkloadMix
      : null;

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
  const mem = computeMemoryAndMaintenance(snapshot, ext, nodeSnap);

  // Only project the shared recent window; the full history is kept for the chart.
  const recentPoints = perf.rwSeries['15m'].slice(-SPARK_POINTS);
  const iopsSpark = spark(recentPoints.map((p) => p.read_iops + p.write_iops));
  const bwSpark = spark(
    recentPoints
      .filter((p) => isFiniteNonNegative(p.read_bps) || isFiniteNonNegative(p.write_bps))
      .map((p) => (p.read_bps ?? 0) + (p.write_bps ?? 0)),
  );
  const latSpark = spark(
    (nodeSnap?.history ?? [])
      .map((h) => h.p99_ms)
      .filter((v): v is number => typeof v === 'number' && Number.isFinite(v))
      .slice(-SPARK_POINTS),
  );

  const bandHistogram = ext?.latency_histogram ?? snapshot.latency_histogram;
  const histogram = bandHistogram && bandHistogram.some((v) => v > 0) ? bandHistogram : null;

  const bandMicroStores = ext?.micro_stores ?? snapshot.micro_stores;
  const heatmapSlots = buildHeatmapSlots(bandMicroStores ?? [], snapshot.agents);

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
