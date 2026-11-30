import { buildSparklineCoords, coordsToLinePath } from './svgScale';

export function SparklineSvg({
  values,
  strokeClass = 'stroke-[#161616]',
  fillClass = 'fill-[#161616]/10',
  ariaLabel,
}: {
  values: number[];
  strokeClass?: string;
  fillClass?: string;
  ariaLabel: string;
}) {
  const w = 120;
  const h = 32;
  const coords = buildSparklineCoords(values, w, h, 2);
  const linePath = coordsToLinePath(coords);
  const areaPath = `${linePath} L${coords[coords.length - 1].x.toFixed(1)},${h} L${coords[0].x.toFixed(1)},${h} Z`;

  return (
    <svg
      viewBox={`0 0 ${w} ${h}`}
      className="h-8 w-28 shrink-0 overflow-visible"
      role="img"
      aria-label={ariaLabel}
    >
      <path d={areaPath} className={fillClass} />
      <path d={linePath} fill="none" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" className={strokeClass} />
    </svg>
  );
}
