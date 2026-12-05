import { t } from '@/lib/i18n';
import * as React from 'react';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { byteText, compact, timeLabel } from '@/lib/format';
import type { ReadWritePoint, ReadWriteSeries } from '../types';
import { buildLinearSeriesPath, buildLinearYTicks, type LinearChartBox } from './svgScale';

const CHART_BOX: LinearChartBox = {
  width: 560,
  height: 180,
  padLeft: 44,
  padRight: 14,
  padTop: 14,
  padBottom: 26,
};

export function ReadWriteDualChart({
  series,
}: {
  series: ReadWriteSeries;
}) {
  const [range, setRange] = React.useState<'15m' | '1h' | '6h'>('15m');
  const points: ReadWritePoint[] = series[range] ?? [];

  const { width: w, height: h, padLeft: padL, padRight: padR } = CHART_BOX;
  const plotW = w - padL - padR;

  const maxVal = Math.max(
    1,
    ...points.flatMap((p) => [
      p.read_iops + p.write_iops > 0 ? p.read_iops : p.read_bps,
      p.read_iops + p.write_iops > 0 ? p.write_iops : p.write_bps,
    ]),
  );
  const useIops = points.some((p) => p.read_iops > 0 || p.write_iops > 0);

  const readPath = buildLinearSeriesPath(points, (p) => (useIops ? p.read_iops : p.read_bps), maxVal, CHART_BOX);
  const writePath = buildLinearSeriesPath(points, (p) => (useIops ? p.write_iops : p.write_bps), maxVal, CHART_BOX);
  const latest = points[points.length - 1];

  const yTicks = buildLinearYTicks(maxVal, CHART_BOX, (val) =>
    useIops ? compact(val) : byteText(val, true),
  );

  const xLabels =
    points.length >= 2
      ? [points[0], points[Math.floor(points.length / 2)], points[points.length - 1]]
      : [];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-4 text-xs">
          <span className="inline-flex items-center gap-1.5 font-medium text-ink">
            <svg viewBox="0 0 18 6" className="h-1.5 w-4" aria-hidden="true">
              <line x1="0" y1="3" x2="18" y2="3" className="stroke-ink" strokeWidth="2" />
            </svg>
            <span>{t('overview.read')}</span>
            <span className="tabular-nums text-muted">
              {latest ? (useIops ? `${compact(latest.read_iops)} ${t('overview.kpi.ops_per_sec')}` : `${byteText(latest.read_bps, true)}/s`) : '-'}
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5 font-medium text-muted">
            <svg viewBox="0 0 18 6" className="h-1.5 w-4" aria-hidden="true">
              <line
                x1="0"
                y1="3"
                x2="18"
                y2="3"
                className="stroke-series-4"
                strokeWidth="2"
                strokeDasharray="4 3"
              />
            </svg>
            <span>{t('overview.write')}</span>
            <span className="tabular-nums text-muted">
              {latest ? (useIops ? `${compact(latest.write_iops)} ${t('overview.kpi.ops_per_sec')}` : `${byteText(latest.write_bps, true)}/s`) : '-'}
            </span>
          </span>
        </div>

        <Tabs value={range} onValueChange={(v) => setRange(v as '15m' | '1h' | '6h')}>
          <TabsList className="h-8">
            <TabsTrigger value="15m" className="px-2.5 text-2xs">
              15m
            </TabsTrigger>
            <TabsTrigger value="1h" className="px-2.5 text-2xs">
              1h
            </TabsTrigger>
            <TabsTrigger value="6h" className="px-2.5 text-2xs">
              6h
            </TabsTrigger>
          </TabsList>
        </Tabs>
      </div>

      {points.length === 0 ? (
        <div className="flex h-44 items-center justify-center rounded-lg border border-dashed border-line bg-canvas text-xs text-subtle">
          {t('telemetry.no_samples', { range })}
        </div>
      ) : (
        <svg viewBox={`0 0 ${w} ${h}`} className="h-44 w-full" role="img" aria-label={t('telemetry.rw_chart')}>
          {yTicks.map((tick, idx) => (
            <g key={idx}>
              <line
                x1={padL}
                y1={tick.y}
                x2={w - padR}
                y2={tick.y}
                className="stroke-line-soft"
                strokeWidth="1"
              />
              <text
                x={padL - 6}
                y={tick.y + 3}
                textAnchor="end"
                className="fill-subtle font-code text-2xs"
              >
                {tick.label}
              </text>
            </g>
          ))}
          {xLabels.map((pt, idx) => {
            const x =
              idx === 0
                ? padL
                : idx === 1
                  ? padL + plotW / 2
                  : padL + plotW;
            const anchor = idx === 0 ? 'start' : idx === 1 ? 'middle' : 'end';
            return (
              <text
                key={`${pt.ts_ms}-${idx}`}
                x={x}
                y={h - 6}
                textAnchor={anchor}
                className="fill-subtle tabular-nums text-2xs"
              >
                {timeLabel(pt.ts_ms)}
              </text>
            );
          })}
          {writePath && (
            <path
              d={writePath}
              fill="none"
              className="stroke-series-4"
              strokeWidth="1.75"
              strokeDasharray="5 3"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
          {readPath && (
            <path
              d={readPath}
              fill="none"
              className="stroke-ink"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
        </svg>
      )}
    </div>
  );
}
