import { pageWindow, pagination } from '../controls/pagination.mjs';
import { escapeHtml as e, icon, badge, byteText, number, percent } from '../format.mjs';
export function deviceTable(devices, { compact = false, query = '', page = 1 } = {}) {
  const normalized = query.trim().toLowerCase();
  const rows = devices.filter((d) =>
    `device-${String(d.id).padStart(2, '0')} ${d.uuid} ${d.kind}`
      .toLowerCase()
      .includes(normalized),
  );
  const p = pageWindow(rows.length, page, compact ? 5 : 10);
  return `<div class="table-wrap"><table><thead><tr><th>Device</th><th>State</th><th>Capacity</th>${compact ? '' : '<th>Type</th>'}<th>Committed range</th><th><span class="sr-only">Details</span></th></tr></thead><tbody>${
    rows
      .slice(p.start, p.end)
      .map(
        (d) =>
          `<tr><td><div class="device-name"><span class="device-icon">${icon('disk')}</span><div><strong>device-${String(d.id).padStart(2, '0')}</strong><small>${e(d.uuid.slice(0, 8))}…${e(d.uuid.slice(-4))}</small></div></div></td><td>${badge(d.state)}</td><td class="mono">${byteText(d.capacity_bytes)}</td>${compact ? '' : `<td><span class="muted">${d.kind === 'image' ? 'Test image' : 'Raw block'}</span></td>`}<td><div class="usage-cell"><div><strong>${byteText(d.committed_bytes)}</strong><span>${number(percent(d.committed_bytes, d.capacity_bytes), 1)}%</span></div><progress class="progress" max="100" value="${percent(d.committed_bytes, d.capacity_bytes)}" aria-label="Device ${d.id} committed ratio"></progress></div></td><td><button class="icon-button" data-device="${d.id}" aria-label="Device ${d.id} details">${icon('chevron')}</button></td></tr>`,
      )
      .join('') ||
    '<tr><td colspan="6"><div class="empty-state">No matching devices</div></td></tr>'
  }</tbody></table></div>${compact ? '' : pagination('Devices', p)}`;
}
export function notices(items) {
  return items
    .map(
      (n) =>
        `<aside class="notice ${n.level === 'critical' ? 'critical' : ''}">${icon('info')}<div><strong>${e(n.title)}</strong><p>${e(n.detail)}</p></div></aside>`,
    )
    .join('');
}
export function services(items) {
  return items.length
    ? items
        .map(
          (s) =>
            `<div class="health-row">${icon(s.name.toLowerCase().includes('nfs') ? 'disk' : 'shield')}<div><strong>${e(s.name)}</strong><p>${e(s.endpoint || s.detail)}</p></div>${badge(s.state)}</div>`,
        )
        .join('')
    : '<div class="empty-state">Service telemetry unavailable</div>';
}
