import { number } from '@/lib/format';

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

export function buildLinearSeriesPath<T>(
  points: T[],
  getter: (point: T) => number,
  maxVal: number,
  box: LinearChartBox,
): string {
  if (points.length === 0) return '';
  const plotW = box.width - box.padLeft - box.padRight;
  const plotH = box.height - box.padTop - box.padBottom;
  if (points.length === 1) {
    const y = box.padTop + plotH - (getter(points[0]) / maxVal) * plotH;
    return `M${box.padLeft},${y.toFixed(1)} L${box.padLeft + plotW},${y.toFixed(1)}`;
  }
  return points
    .map((p, idx) => {
      const x = box.padLeft + (idx / (points.length - 1)) * plotW;
      const y = box.padTop + plotH - (Math.max(0, getter(p)) / maxVal) * plotH;
      return `${idx === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');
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

export function formatBucketEdge(bucketIdx: number): string {
  const ns = Math.pow(2, bucketIdx);
  if (ns < 1_000) return `${Math.round(ns)}ns`;
  if (ns < 1_000_000) return `${number(ns / 1_000, ns < 10_000 ? 1 : 0)}us`;
  if (ns < 1_000_000_000) return `${number(ns / 1_000_000, ns < 10_000_000 ? 1 : 0)}ms`;
  return `${number(ns / 1_000_000_000, 1)}s`;
}

export function msToBucketIndex(ms: number): number {
  if (!Number.isFinite(ms) || ms <= 0) return 0;
  const ns = ms * 1_000_000;
  return Math.min(63, Math.max(0, Math.log2(ns)));
}
