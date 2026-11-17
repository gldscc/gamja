import { compact, icon, timeLabel } from './format.mjs';

export function ioChart(history, minutes = 15, capturedAt = null) {
  const last = capturedAt ?? history.at(-1)?.at_ms ?? Date.now();
  const points = history.filter((s) => s.at_ms >= last - minutes * 60000);
  if (points.filter((p) => p.read_iops !== null || p.write_iops !== null).length < 2)
    return `<div class="chart-placeholder">${icon('activity')}<strong>No operation measurements yet</strong></div>`;
  const width = 760,
    height = 205,
    left = 42,
    right = 12,
    top = 10,
    bottom = 28;
  const all = points
    .flatMap((p) => [p.read_iops, p.write_iops])
    .filter((v) => typeof v === 'number' && Number.isFinite(v));
  const raw = Math.max(1, ...all),
    power = 10 ** Math.floor(Math.log10(raw)),
    max = Math.ceil(raw / (power / 2)) * (power / 2);
  const start = last - minutes * 60000,
    span = Math.max(1, last - start),
    plotW = width - left - right,
    plotH = height - top - bottom;
  const x = (p) => left + ((p.at_ms - start) / span) * plotW,
    y = (v) => top + plotH - (v / max) * plotH;
  const maxGap = ((minutes * 60000) / 60) * 2;
  function path(field) {
    let active = false;
    let previous = null;
    return points
      .map((p) => {
        if (typeof p[field] !== 'number') {
          active = false;
          return '';
        }
        const command = active && previous !== null && p.at_ms - previous <= maxGap ? 'L' : 'M';
        previous = p.at_ms;
        active = true;
        return `${command}${x(p).toFixed(1)},${y(p[field]).toFixed(1)}`;
      })
      .join(' ');
  }
  const read = path('read_iops'),
    write = path('write_iops');
  const grids = Array.from({ length: 5 }, (_, i) => {
    const yy = top + (i * plotH) / 4;
    return `<line class="grid" x1="${left}" x2="${width - right}" y1="${yy}" y2="${yy}"/><text x="${left - 10}" y="${yy + 3}" text-anchor="end">${compact(max - (i * max) / 4)}</text>`;
  }).join('');
  const labels = Array.from(
    { length: 5 },
    (_, i) =>
      `<text x="${left + (i * plotW) / 4}" y="${height - 5}" text-anchor="${i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}">${timeLabel(start + (i * span) / 4)}</text>`,
  ).join('');
  let area = '';
  if (
    points.every(
      (p, i) =>
        typeof p.read_iops === 'number' && (i === 0 || p.at_ms - points[i - 1].at_ms <= maxGap),
    )
  )
    area = `<path d="${read} L${x(points.at(-1)).toFixed(1)},${top + plotH} L${left},${top + plotH} Z" fill="url(#io-fill)" stroke="none"/>`;
  return `<svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Read and write Store operations, ${minutes} minutes"><defs><linearGradient id="io-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#000" stop-opacity=".07"/><stop offset="100%" stop-color="#000" stop-opacity="0"/></linearGradient></defs>${grids}${area}<path d="${read}" fill="none" stroke="#292929" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><path d="${write}" fill="none" stroke="#a3a3a3" stroke-width="1.5" stroke-dasharray="4 4"/>${labels}</svg>`;
}

export function capacityBars(devices) {
  return (
    devices
      .map((d) => {
        const fraction =
          d.capacity_bytes > 0 ? Math.max(0, Math.min(1, d.committed_bytes / d.capacity_bytes)) : 0;
        const height = (fraction * 106).toFixed(1);
        return `<svg viewBox="0 0 64 106" preserveAspectRatio="none" role="img" aria-label="Device ${d.id}, ${Math.round(fraction * 100)}% committed"><rect x="0" y="0" width="64" height="106" rx="4" fill="#f0f0f0"/><path d="M0 ${106 - height}h64v${height}a0 0 0 0 1 0 0H0Z" fill="${['#262626', '#6b6b6b', '#a0a0a0'][d.id % 3]}"/></svg>`;
      })
      .join('') || '<span class="muted">No devices</span>'
  );
}
