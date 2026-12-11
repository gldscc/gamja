export interface SvgCoord {
  x: number;
  y: number;
}

export interface LinearChartBox {
  width: number;
  height: number;
  padLeft: number;
  padRight: number;
  padTop: number;
  padBottom: number;
}

export function buildSparklineCoords(
  values: number[],
  width: number,
  height: number,
  pad: number,
): SvgCoord[] {
  const safe = values.length >= 2 ? values : [0, 0];
  const min = Math.min(...safe);
  const max = Math.max(...safe);
  const span = max - min || 1;
  return safe.map((v, idx) => ({
    x: pad + (idx / (safe.length - 1)) * (width - pad * 2),
    y: height - pad - ((v - min) / span) * (height - pad * 2),
  }));
}

export function coordsToLinePath(coords: SvgCoord[]): string {
  return coords
    .map((pt, i) => `${i === 0 ? 'M' : 'L'}${pt.x.toFixed(1)},${pt.y.toFixed(1)}`)
    .join(' ');
}

interface TimestampedPoint {
  ts_ms: number;
}

interface LinearTimeTick {
  timestamp: number;
  x: number;
  anchor: 'start' | 'middle' | 'end';
}

interface LinearTimeAxis {
  x: (timestamp: number) => number;
  ticks: LinearTimeTick[];
}

export function buildLinearTimeAxis(
  points: readonly TimestampedPoint[],
  box: LinearChartBox,
): LinearTimeAxis {
  let start = points[0]?.ts_ms ?? 0;
  let end = start;
  for (const { ts_ms } of points) {
    start = Math.min(start, ts_ms);
    end = Math.max(end, ts_ms);
  }

  const span = end - start;
  const plotW = box.width - box.padLeft - box.padRight;
  const x = (timestamp: number) =>
    box.padLeft + (span === 0 ? 0.5 : (timestamp - start) / span) * plotW;
  const tick = (timestamp: number, anchor: LinearTimeTick['anchor']): LinearTimeTick => ({
    timestamp,
    x: x(timestamp),
    anchor,
  });

  if (points.length === 0) return { x, ticks: [] };
  if (span === 0) return { x, ticks: [tick(start, 'middle')] };

  // Choose an actual interior sample nearest the temporal midpoint.
  const center = start + span / 2;
  let midpoint: number | undefined;
  for (const { ts_ms } of points) {
    if (ts_ms <= start || ts_ms >= end) continue;
    if (midpoint === undefined || Math.abs(ts_ms - center) <= Math.abs(midpoint - center)) {
      midpoint = ts_ms;
    }
  }

  const ticks = [tick(start, 'start')];
  if (midpoint !== undefined) ticks.push(tick(midpoint, 'middle'));
  ticks.push(tick(end, 'end'));
  return { x, ticks };
}

export function buildLinearSeriesPath<T extends TimestampedPoint>(
  points: readonly T[],
  getter: (point: T) => number,
  maxVal: number,
  box: LinearChartBox,
  axis: LinearTimeAxis,
): string {
  const plotH = box.height - box.padTop - box.padBottom;
  const coords = points.map((p) => ({
    x: axis.x(p.ts_ms),
    y: box.padTop + plotH - (Math.max(0, getter(p)) / maxVal) * plotH,
  }));
  // A zero-length round-capped segment marks one sample without fabricating a time span.
  if (coords.length === 1) coords.push(coords[0]);
  return coordsToLinePath(coords);
}

export function buildLinearYTicks(
  maxVal: number,
  box: LinearChartBox,
  formatLabel: (val: number) => string,
  fractions: number[] = [0, 0.5, 1],
) {
  const plotH = box.height - box.padTop - box.padBottom;
  return fractions.map((frac) => ({
    y: box.padTop + plotH * (1 - frac),
    label: formatLabel(maxVal * frac),
  }));
}

export const LATENCY_BUCKET_COUNT = 64;
const NS_PER_MS = 1_000_000;

// Mirror model::histogram::latency_bucket_index: inclusive integer-ns bounds,
// with bucket 0 starting at zero and the last bucket saturating.
export function formatBucketRange(index: number): { from: string; to: string } {
  const from = index === 0 ? 0n : (1n << BigInt(index - 1)) + 1n;
  // BigInt keeps the +1 exact even beyond Number.MAX_SAFE_INTEGER.
  return {
    from: `${from}ns`,
    to: index === LATENCY_BUCKET_COUNT - 1 ? '∞' : `${1n << BigInt(index)}ns`,
  };
}

export function msToBucketIndex(ms: number): number {
  if (!Number.isFinite(ms) || ms <= 0) return 0;
  const index = Math.max(0, Math.floor(Math.log2(ms * NS_PER_MS)));
  // Compare in milliseconds, as reported by latency_percentiles_ms, so
  // rounding during the ns conversion cannot move an inclusive upper edge.
  return Math.min(LATENCY_BUCKET_COUNT - 1, ms > 2 ** index / NS_PER_MS ? index + 1 : index);
}
