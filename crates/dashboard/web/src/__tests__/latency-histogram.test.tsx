import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { LatencyHistogramSvg } from '@/components/admin/telemetry/LatencyHistogramSvg';
import { msToBucketIndex } from '@/components/admin/telemetry/svgScale';
import { TooltipProvider } from '@/components/ui/tooltip';
import { t } from '@/lib/i18n';

function renderChart(p50Ms: number | null = null, p99Ms: number | null = null) {
  render(
    <TooltipProvider>
      <LatencyHistogramSvg histogram={Array(64).fill(1)} p50Ms={p50Ms} p99Ms={p99Ms} />
    </TooltipProvider>,
  );
  return screen.getByRole('img', { name: t('telemetry.histogram') });
}

describe('LatencyHistogramSvg inclusive bucket boundaries', () => {
  it.each([
    [0, '0ns - 1ns'],
    [1, '2ns - 2ns'],
    [2, '3ns - 4ns'],
    [20, '524289ns - 1048576ns'],
    [62, '2305843009213693953ns - 4611686018427387904ns'],
    [63, '4611686018427387905ns - ∞'],
  ])('renders the exact bounds for bucket %i', (index, range) => {
    const chart = renderChart();
    const bars = chart.querySelectorAll('rect');
    expect(bars).toHaveLength(64);
    fireEvent.focus(bars[index]);
    expect(screen.getByRole('tooltip')).toHaveTextContent(`Bucket #${index} (${range})`);
  });

  it('aligns the 1ns and 1ms labels and percentile markers with their bucket centers', () => {
    const chart = renderChart(0.000001, 1);
    const bars = chart.querySelectorAll('rect');
    const center = (index: number) =>
      Number(bars[index].getAttribute('x')) + Number(bars[index].getAttribute('width')) / 2;
    expect(screen.getByText('1ns')).toHaveAttribute('x', String(center(0)));
    expect(screen.getByText('1ms')).toHaveAttribute('x', String(center(20)));
    expect(chart.querySelector('line.stroke-accent')).toHaveAttribute('x1', String(center(0)));
    expect(chart.querySelector('line.stroke-danger')).toHaveAttribute('x1', String(center(20)));
    expect(bars[19]).not.toHaveClass('fill-danger');
    expect(bars[20]).toHaveClass('fill-danger');
  });

  it('places a saturated percentile marker at the final bucket center', () => {
    const chart = renderChart(null, 2 ** 63 / 1_000_000);
    const bar = chart.querySelectorAll('rect')[63];
    const x = Number(bar.getAttribute('x')) + Number(bar.getAttribute('width')) / 2;
    expect(chart.querySelector('line.stroke-danger')).toHaveAttribute('x1', String(x));
    expect(bar).toHaveClass('fill-danger');
  });
});

describe('msToBucketIndex', () => {
  it('matches the backend percentile representatives at every inclusive power-of-two edge', () => {
    expect(msToBucketIndex(0)).toBe(0);
    for (let index = 0; index < 64; index++) {
      expect(msToBucketIndex(2 ** index / 1_000_000)).toBe(index);
    }
  });

  it('advances to the next bucket above an inclusive upper bound', () => {
    for (const index of [0, 1, 2, 20, 40, 49]) {
      expect(msToBucketIndex((2 ** index + 1) / 1_000_000)).toBe(index + 1);
    }
    expect(msToBucketIndex(1)).toBe(20);
  });

  it('saturates at bucket 63 above the last finite upper edge', () => {
    expect(msToBucketIndex(2 ** 62 / 1_000_000)).toBe(62);
    expect(msToBucketIndex(1.5 * 2 ** 62 / 1_000_000)).toBe(63);
    expect(msToBucketIndex(2 ** 64 / 1_000_000)).toBe(63);
  });
});
