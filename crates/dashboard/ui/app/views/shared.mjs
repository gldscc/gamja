import { pageWindow, pagination, pagedSurface } from '../controls/pagination.mjs';
import { escapeHtml as e, icon, badge, byteText, number, percent } from '../format.mjs';
import { t } from '../i18n.mjs';
import { pagedTable } from './primitives.mjs';

export function deviceTable(
  devices,
  { compact = false, query = '', page = 1, scope = 'Devices', pageSize } = {},
) {
  const normalized = query.trim().toLowerCase();
  const rows = (devices || []).filter((d) =>
    `device-${String(d.id).padStart(2, '0')} ${d.uuid} ${d.kind}`
      .toLowerCase()
      .includes(normalized),
  );
  const p = pageWindow(rows.length, page, pageSize ?? (compact ? 4 : 10));
  const body = rows
    .slice(p.start, p.end)
    .map(
      (d) =>
        `<tr><td><div class="device-name"><span class="device-icon">${icon('disk')}</span><div><strong>device-${String(d.id).padStart(2, '0')}</strong><small>${e(d.uuid.slice(0, 8))}…${e(d.uuid.slice(-4))}</small></div></div></td><td>${badge(d.state)}</td><td class="mono">${byteText(d.capacity_bytes)}</td>${compact ? '' : `<td><span class="muted">${e(d.kind === 'image' ? t('volumes.test_image') : t('volumes.raw_block'))}</span></td>`}<td><div class="usage-cell"><div><strong>${byteText(d.committed_bytes)}</strong><span>${number(percent(d.committed_bytes, d.capacity_bytes), 1)}%</span></div><progress class="progress" max="100" value="${percent(d.committed_bytes, d.capacity_bytes)}" aria-label="${e(t('volumes.device'))} ${d.id}"></progress></div></td><td><button class="icon-button" data-device="${d.id}" aria-label="${e(t('volumes.device'))} ${d.id} ${e(t('volumes.details'))}">${icon('chevron')}</button></td></tr>`,
    )
    .join('');
  return pagedTable({
    headHtml: `<tr><th>${e(t('volumes.device'))}</th><th>${e(t('volumes.state'))}</th><th>${e(t('volumes.capacity'))}</th>${compact ? '' : `<th>${e(t('volumes.type'))}</th>`}<th>${e(t('volumes.committed_range'))}</th><th><span class="sr-only">${e(t('volumes.details'))}</span></th></tr>`,
    bodyHtml: body,
    emptyHtml: e(t('volumes.no_matching')),
    scope,
    pageInfo: p,
    size: compact ? 'sm' : 'md',
  });
}

export function notices(items) {
  return items
    .map(
      (n) =>
        `<aside class="notice ${n.level === 'critical' ? 'critical' : ''}">${icon('info')}<div><strong>${e(n.title)}</strong><p>${e(n.detail)}</p></div></aside>`,
    )
    .join('');
}

export function services(items = [], { page = 1, scope = 'OverviewServices', pageSize = 4 } = {}) {
  const list = Array.isArray(items) ? items : [];
  const p = pageWindow(list.length, page, pageSize);
  const rows = list
    .slice(p.start, p.end)
    .map(
      (s) =>
        `<div class="health-row">${icon(s.name.toLowerCase().includes('nfs') ? 'disk' : 'shield')}<div><strong>${e(s.name)}</strong><p>${e(s.endpoint || s.detail)}</p></div>${badge(s.state)}</div>`,
    )
    .join('');
  const bodyHtml = rows
    ? `<div class="health-list">${rows}</div>`
    : `<div class="empty-state">${e(t('overview.services_unavailable'))}</div>`;
  return pagedSurface({ bodyHtml, footerHtml: pagination(scope, p), size: 'sm' });
}

export function formatUsageBytes(value, truncated = false) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return '—';
  return `${truncated ? '≥ ' : ''}${byteText(value)}`;
}

export function usageKindLabel(kind) {
  if (kind === 'bucket') return t('usage.kind.bucket');
  if (kind === 'share') return t('usage.kind.share');
  if (kind === 'registry') return t('usage.kind.registry');
  return String(kind || '—');
}

export function usageSpaceKey(space) {
  return `${space?.kind || 'space'}:${space?.id || space?.name || ''}`;
}

export function resolveUsageSummary(spaces = [], summary = null) {
  const list = Array.isArray(spaces) ? spaces : [];
  if (summary && typeof summary === 'object') return summary;
  if (!list.length) return null;
  const sumKind = (kind) => {
    const items = list.filter((sp) => (kind ? sp.kind === kind : true));
    const measured = items.filter(
      (sp) => typeof sp.logical_bytes === 'number' && Number.isFinite(sp.logical_bytes),
    );
    if (!measured.length) return null;
    return measured.reduce((acc, sp) => acc + sp.logical_bytes, 0);
  };
  const measuredItems = list.filter(
    (sp) => typeof sp.item_count === 'number' && Number.isFinite(sp.item_count),
  );
  return {
    total_logical_bytes: sumKind(null),
    total_stored_bytes: null,
    total_items: measuredItems.length
      ? measuredItems.reduce((acc, sp) => acc + sp.item_count, 0)
      : null,
    bucket_logical_bytes: sumKind('bucket'),
    share_logical_bytes: sumKind('share'),
    registry_logical_bytes: sumKind('registry'),
    bucket_count: list.filter((sp) => sp.kind === 'bucket').length,
    share_count: list.filter((sp) => sp.kind === 'share').length,
    registry_count: list.filter((sp) => sp.kind === 'registry').length,
    truncated: list.some((sp) => sp.truncated === true),
    captured_at_ms: 0,
  };
}
