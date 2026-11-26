import { byteText, number, percent, escapeHtml as e, badge, icon } from '../format.mjs';
import { pageWindow, pagination } from '../controls/pagination.mjs';
import { analysis, inventory, operations } from './management.mjs';
import { formatUsageBytes, resolveUsageSummary, usageKindLabel, usageSpaceKey } from './shared.mjs';
import { t } from '../i18n.mjs';
import {
  detailPaneItem,
  keyValueList,
  masterDetail,
  masterRow,
  masterToolbar,
  summaryBar,
} from './primitives.mjs';

function formatTimestampUtc(ms) {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return '—';
  return `${new Date(ms).toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

function storageUsageSection(s, state = {}) {
  const { usageQuery = '', usageKind = '', usagePage = 1, selectedUsage = null } = state;
  const spaces = Array.isArray(s.storage_usage) ? s.storage_usage : [];
  const summary = resolveUsageSummary(spaces, s.storage_usage_summary);
  const totalLogical =
    typeof summary?.total_logical_bytes === 'number' && Number.isFinite(summary.total_logical_bytes)
      ? summary.total_logical_bytes
      : null;
  const kindTruncated = (kind) => spaces.some((sp) => sp.kind === kind && sp.truncated === true);

  const normalized = String(usageQuery).trim().toLowerCase();
  const filtered = spaces.filter((sp) => {
    if (usageKind && sp.kind !== usageKind) return false;
    if (!normalized) return true;
    const hay = `${sp.name || ''} ${sp.id || ''} ${sp.kind || ''} ${sp.owner || ''} ${sp.dataset ?? ''}`.toLowerCase();
    return hay.includes(normalized);
  });

  const up = pageWindow(filtered.length, usagePage, 6);
  const pagedSpaces = filtered.slice(up.start, up.end);
  const activeKey = pagedSpaces.some((sp) => usageSpaceKey(sp) === selectedUsage)
    ? selectedUsage
    : pagedSpaces[0]
      ? usageSpaceKey(pagedSpaces[0])
      : null;

  const usageSummaryHtml = summaryBar(
    [
      {
        label: t('usage.total_logical'),
        valueHtml: e(formatUsageBytes(summary?.total_logical_bytes, summary?.truncated === true)),
        subHtml:
          totalLogical === null
            ? e(t('usage.unmeasured'))
            : `${
                typeof summary?.total_items === 'number' && Number.isFinite(summary.total_items)
                  ? `${e(number(summary.total_items))} ${e(t('usage.items_unit'))}`
                  : `${e(number(spaces.length))} ${e(t('usage.spaces_count'))}`
              }${summary?.truncated ? ` · ${e(t('usage.truncated_short'))}` : ''}`,
      },
      {
        label: t('usage.buckets_logical'),
        valueHtml: e(formatUsageBytes(summary?.bucket_logical_bytes, kindTruncated('bucket'))),
        subHtml: `${e(number(summary?.bucket_count ?? 0))} ${e(t('usage.buckets_count'))}`,
      },
      {
        label: t('usage.shares_logical'),
        valueHtml: e(formatUsageBytes(summary?.share_logical_bytes, kindTruncated('share'))),
        subHtml: `${e(number(summary?.share_count ?? 0))} ${e(t('usage.shares_count'))}`,
      },
      {
        label: t('usage.registry_logical'),
        valueHtml: e(formatUsageBytes(summary?.registry_logical_bytes, kindTruncated('registry'))),
        subHtml: `${e(number(summary?.registry_count ?? 0))} ${e(t('usage.repos_count'))}`,
      },
    ],
    'usage-summary-bar',
  );

  const toolbarHtml = masterToolbar({
    searchId: 'usage-search',
    searchValue: usageQuery,
    searchPlaceholder: t('usage.search_placeholder'),
    searchLabel: t('usage.search_label'),
    filterId: 'usage-kind-filter',
    filterLabel: t('usage.filter_label'),
    filterValue: usageKind,
    filterOptions: [
      ['', t('usage.kind.all')],
      ['bucket', t('usage.buckets_logical')],
      ['share', t('usage.shares_logical')],
      ['registry', t('usage.registry_logical')],
    ],
  });

  const shareInfo = (sp) => {
    const measured = typeof sp.logical_bytes === 'number' && Number.isFinite(sp.logical_bytes);
    if (!measured || totalLogical === null || totalLogical <= 0) {
      return { pct: 0, label: '—' };
    }
    const pct = percent(sp.logical_bytes, totalLogical);
    return { pct, label: `${number(pct, 1)}%` };
  };

  const rowsHtml = pagedSpaces.length
    ? pagedSpaces
        .map((sp) => {
          const key = usageSpaceKey(sp);
          const share = shareInfo(sp);
          const itemLabel =
            typeof sp.item_count === 'number' && Number.isFinite(sp.item_count)
              ? `${number(sp.item_count)} ${t('usage.items_unit')}`
              : '—';
          return masterRow({
            attr: 'data-select-usage',
            value: key,
            title: sp.name || sp.id || '—',
            sub: `${usageKindLabel(sp.kind)} · ${itemLabel}`,
            metaHtml: `<span class="mono usage-row-bytes">${e(formatUsageBytes(sp.logical_bytes, sp.truncated === true))}</span><span class="badge outline tabular">${e(share.label)}</span>`,
            selected: key === activeKey,
          });
        })
        .join('')
    : `<div class="empty-state">${e(spaces.length ? t('usage.no_matching') : t('usage.no_spaces'))}</div>`;

  const detailHtml = pagedSpaces.length
    ? pagedSpaces
        .map((sp) => {
          const key = usageSpaceKey(sp);
          const share = shareInfo(sp);
          const modeLabel = sp.read_only ? t('user.readonly') : t('user.readwrite');
          const kvHtml = keyValueList(
            [
              [
                t('usage.logical_bytes'),
                e(formatUsageBytes(sp.logical_bytes, sp.truncated === true)),
                { mono: true },
              ],
              [t('usage.stored_bytes'), e(formatUsageBytes(sp.stored_bytes, false)), { mono: true }],
              [
                t('usage.items'),
                typeof sp.item_count === 'number' && Number.isFinite(sp.item_count)
                  ? e(number(sp.item_count))
                  : '—',
                { mono: true },
              ],
              [t('usage.mode'), e(modeLabel)],
              [
                t('usage.dataset'),
                sp.dataset !== null && sp.dataset !== undefined ? e(String(sp.dataset)) : '—',
                { mono: true },
              ],
              [t('usage.owner'), sp.owner ? e(sp.owner) : '—', { mono: Boolean(sp.owner) }],
              [
                t('usage.updated'),
                e(formatTimestampUtc(sp.updated_at_ms)),
                { mono: Boolean(sp.updated_at_ms) },
              ],
            ],
            'usage-detail-kv',
          );
          const truncNotice = sp.truncated
            ? `<aside class="notice usage-truncation-notice">${icon('info')}<div><strong>${e(t('usage.truncated_short'))}</strong><p>${e(t('usage.truncated_note'))}</p></div></aside>`
            : '';
          return detailPaneItem({
            attr: 'data-detail-usage',
            value: key,
            selected: key === activeKey,
            bodyHtml: `<section class="panel"><div class="panel-heading"><div><h2>${e(sp.name || sp.id || '—')}</h2><p>${e(usageKindLabel(sp.kind))}</p></div><span class="badge">${e(modeLabel)}</span></div><div class="panel-body"><div class="usage-share-meter"><div class="usage-share-head"><span>${e(t('usage.share_of_total'))}</span><strong class="mono">${e(share.label)}</strong></div><progress class="progress" max="100" value="${share.pct}" aria-label="${e(t('usage.share_of_total'))}"></progress></div>${kvHtml}${truncNotice}</div></section>`,
          });
        })
        .join('')
    : `<section class="panel"><div class="empty-state">${e(t('detail.select_item'))}</div></section>`;

  const usageMasterDetail = masterDetail({
    titleHtml: `<h2>${e(t('usage.spaces_usage'))} <span class="muted">(${filtered.length})</span></h2>`,
    toolbarHtml,
    rowsHtml,
    detailHtml,
    footerHtml: pagination('StorageUsage', up),
    listSize: 'master',
  });

  return `<section id="storage-usage-panel" class="storage-usage-section">${usageSummaryHtml}${usageMasterDetail}</section>`;
}

export function volumes(s, state = {}) {
  const { query = '', deviceFilter = '', devicePage = 1, selectedDevice = null } = state;
  const normalized = String(query).trim().toLowerCase();
  const devices = (s.devices || []).filter((d) => {
    if (deviceFilter === 'ready' && d.state !== 'ready') return false;
    if (deviceFilter === 'block' && d.kind !== 'block') return false;
    if (deviceFilter === 'image' && d.kind !== 'image') return false;
    return (
      !normalized ||
      `device-${String(d.id).padStart(2, '0')} ${d.uuid} ${d.kind} ${d.path || ''}`
        .toLowerCase()
        .includes(normalized)
    );
  });
  const p = pageWindow(devices.length, devicePage, 10);
  const pagedDevices = devices.slice(p.start, p.end);
  const activeId = pagedDevices.some((d) => d.id === selectedDevice)
    ? selectedDevice
    : (pagedDevices[0]?.id ?? null);

  const toolbarHtml = masterToolbar({
    searchId: 'device-search',
    searchValue: query,
    searchPlaceholder: t('volumes.search_placeholder'),
    searchLabel: t('volumes.search_label'),
    filterId: 'device-state-filter',
    filterLabel: t('volumes.filter_label'),
    filterValue: deviceFilter,
    filterOptions: [
      ['', t('filter.all')],
      ['ready', t('volumes.filter_ready')],
      ['block', t('volumes.raw_block')],
      ['image', t('volumes.test_image')],
    ],
  });

  const rowsHtml = pagedDevices.length
    ? pagedDevices
        .map((d) => {
          const pct = number(percent(d.committed_bytes, d.capacity_bytes), 1);
          return masterRow({
            attr: 'data-select-device',
            value: d.id,
            title: `device-${String(d.id).padStart(2, '0')}`,
            sub: `${byteText(d.capacity_bytes)} · ${pct}%`,
            metaHtml: badge(d.state),
            selected: d.id === activeId,
            extraAttrs: `data-device="${e(d.id)}"`,
          });
        })
        .join('')
    : `<div class="empty-state">${e(t('volumes.no_matching'))}</div>`;

  const detailHtml = pagedDevices.length
    ? pagedDevices
        .map((d) =>
          detailPaneItem({
            attr: 'data-detail-device',
            value: d.id,
            selected: d.id === activeId,
            bodyHtml: `<section class="panel"><div class="panel-heading"><h2>device-${String(d.id).padStart(2, '0')}</h2>${badge(d.state)}</div><div class="panel-body">${deviceDetails(d)}</div></section>`,
          }),
        )
        .join('')
    : `<section class="panel"><div class="empty-state">${e(t('detail.select_item'))}</div></section>`;

  const summaryHtml = summaryBar(
    [
      {
        label: t('volumes.registered'),
        valueHtml: byteText(s.volume.capacity_bytes),
        subHtml: `${s.devices.length} ${e(t('overview.devices_count'))} · <span class="mono">${e(s.volume.id.slice(0, 12))}</span>`,
      },
      {
        label: t('overview.committed'),
        valueHtml: byteText(s.volume.committed_bytes),
        subHtml: `${number(percent(s.volume.committed_bytes, s.volume.capacity_bytes), 1)}% ${e(t('volumes.used'))}`,
      },
      {
        label: t('volumes.write_state'),
        valueHtml: badge(s.runtime.state),
        subHtml: e(s.volume.append_only ? t('volumes.append_only') : t('volumes.segment_reuse')),
      },
    ],
    'volume-summary',
  );

  const deviceMasterDetail = masterDetail({
    id: 'device-table',
    titleHtml: `<h2>${e(t('overview.devices'))} <span class="muted">(${devices.length})</span></h2>`,
    toolbarHtml,
    rowsHtml,
    detailHtml,
    footerHtml: pagination('Devices', p),
  });

  return `${summaryHtml}
    ${deviceMasterDetail}
    ${storageUsageSection(s, state)}
    ${operations(s, state)}
    ${inventory(s)}
    ${analysis(s)}`;
}

export function deviceDetails(d) {
  return `<dl class="detail-list"><div><dt>${e(t('volumes.device'))}</dt><dd>device-${String(d.id).padStart(2, '0')}</dd></div><div><dt>${e(t('volumes.state'))}</dt><dd>${badge(d.state)}</dd></div>${d.path ? `<div><dt>${e(t('volumes.path'))}</dt><dd class="mono">${e(d.path)}</dd></div>` : ''}${d.error ? `<div><dt>${e(t('volumes.probe_error'))}</dt><dd>${e(d.error)}</dd></div>` : ''}<div><dt>${e(t('volumes.uuid'))}</dt><dd class="mono">${e(d.uuid)}</dd></div><div><dt>${e(t('volumes.type'))}</dt><dd>${e(d.kind === 'image' ? t('volumes.test_image') : t('volumes.raw_block_device'))}</dd></div><div><dt>${e(t('volumes.registered'))}</dt><dd>${byteText(d.capacity_bytes)}</dd></div><div><dt>${e(t('volumes.observed_capacity'))}</dt><dd>${byteText(d.observed_capacity_bytes)}</dd></div><div><dt>${e(t('volumes.committed_range'))}</dt><dd>${byteText(d.committed_bytes)}</dd></div><div><dt>${e(t('volumes.pending_append'))}</dt><dd>${byteText(d.pending_bytes)}</dd></div><div><dt>${e(t('volumes.sectors'))}</dt><dd class="mono">${d.logical_sector_bytes} / ${d.physical_sector_bytes} B</dd></div></dl><p class="dialog-note">${e(t('volumes.committed_note'))}</p>`;
}
