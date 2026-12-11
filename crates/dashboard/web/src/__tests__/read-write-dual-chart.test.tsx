import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ReadWriteDualChart } from '@/components/admin/telemetry/ReadWriteDualChart';
import { timeLabel } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ReadWriteSeries } from '@/components/admin/types';

const START_MS = Date.UTC(2026, 0, 1, 12);
const atMinute = (minute: number) => START_MS + minute * 60_000;

function renderChart(minutes: number[]) {
  const series: ReadWriteSeries = {
    '15m': minutes.map((minute, index) => ({
      ts_ms: atMinute(minute),
      read_bps: 0,
      write_bps: 0,
      read_iops: (index + 1) * 10,
      write_iops: (index + 1) * 5,
    })),
    '1h': [],
    '6h': [],
  };
  render(<ReadWriteDualChart series={series} />);
}

function expectTimeGeometry(
  pathXs: number[],
  ticks: [minute: number, x: number, anchor: string][],
) {
  const chart = screen.getByRole('img', { name: t('telemetry.rw_chart') });
  const paths = Array.from(chart.querySelectorAll('path'), (path) =>
    Array.from((path.getAttribute('d') ?? '').matchAll(/[ML]([\d.]+),[\d.]+/g), (match) =>
      Number(match[1]),
    ),
  );
  expect(paths).toEqual([pathXs, pathXs]);
  const timeTicks = Array.from(chart.querySelectorAll('text.tabular-nums'), (tick) => ({
    label: tick.textContent,
    x: Number(tick.getAttribute('x')),
    anchor: tick.getAttribute('text-anchor'),
  }));
  expect(timeTicks).toEqual(
    ticks.map(([minute, x, anchor]) => ({ label: timeLabel(atMinute(minute)), x, anchor })),
  );
}

describe('ReadWriteDualChart time axis', () => {
  it('draws only the two endpoint ticks for two samples', () => {
    renderChart([0, 5]);

    expectTimeGeometry([44, 546], [
      [0, 44, 'start'],
      [5, 546, 'end'],
    ]);
  });

  it('aligns a four-sample midpoint tick with the corresponding plotted sample', () => {
    renderChart([0, 1, 2, 3]);

    expectTimeGeometry([44, 211.3, 378.7, 546], [
      [0, 44, 'start'],
      [2, 378.7, 'middle'],
      [3, 546, 'end'],
    ]);
  });

  it('spaces both paths and their ticks according to unequal time intervals', () => {
    renderChart([0, 4, 9, 10]);

    expectTimeGeometry([44, 244.8, 495.8, 546], [
      [0, 44, 'start'],
      [4, 244.8, 'middle'],
      [10, 546, 'end'],
    ]);
  });

  it('centers the only sample and its tick without inventing a time span', () => {
    renderChart([0]);

    expectTimeGeometry([295, 295], [[0, 295, 'middle']]);
  });

  it('uses one centered tick and finite coordinates when timestamps coincide', () => {
    renderChart([0, 0, 0]);

    expectTimeGeometry([295, 295, 295], [[0, 295, 'middle']]);
  });

  it('does not introduce a midpoint tick when only two timestamps are distinct', () => {
    renderChart([0, 0, 5, 5]);

    expectTimeGeometry([44, 44, 546, 546], [
      [0, 44, 'start'],
      [5, 546, 'end'],
    ]);
  });

  it('retains the empty-state message without rendering a chart', () => {
    renderChart([]);

    expect(screen.getByText(t('telemetry.no_samples', { range: '15m' }))).toBeInTheDocument();
    expect(screen.queryByRole('img', { name: t('telemetry.rw_chart') })).not.toBeInTheDocument();
  });
});
