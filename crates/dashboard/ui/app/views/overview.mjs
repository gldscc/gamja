import { bytes, byteText, number, latency, percent, escapeHtml as e, icon, badge } from '../format.mjs';
import { ioChart, capacityBars } from '../charts.mjs';
import { deviceTable, formatUsageBytes, resolveUsageSummary, services } from './shared.mjs';
import { erasureAutoBanner } from './ops.mjs';
import { keyValueList } from './primitives.mjs';
import { t } from '../i18n.mjs';

const metric = (label, value, unit, footer, symbol) =>
  `<section class="panel metric"><div class="metric-label"><span>${label}</span>${icon(symbol)}</div><div class="metric-value">${value}<small>${unit}</small></div><div class="metric-footer">${footer}</div></section>`;

function healthVerdict(s, ratio) {
  const devices = Array.isArray(s.devices) ? s.devices : [];
  const svcList = Array.isArray(s.services) ? s.services : [];
  const notices = Array.isArray(s.notices) ? s.notices : [];
  const readyDevices = devices.filter((d) => ['ready', 'online'].includes(d.state)).length;
  const liveServices = svcList.filter((svc) => ['ready', 'listening', 'online'].includes(svc.state)).length;
  const criticalNotices = notices.filter((n) => n.level === 'critical');
  const attention =
    s.runtime?.state !== 'ready' ||
    criticalNotices.length > 0 ||
    (devices.length > 0 && readyDevices < devices.length);
  const title = attention
    ? s.runtime?.state === 'fenced'
      ? t('overview.fenced')
      : s.runtime?.state === 'draining'
        ? t('overview.draining')
        : t('overview.attention')
    : t('overview.healthy');
  const summary = attention
    ? `${readyDevices}/${devices.length} ${t('overview.summary_devices_ready')} · ${liveServices}/${svcList.length} ${t('overview.summary_services_active')} · ${criticalNotices.length || notices.length} ${t('overview.summary_notices')}.`
    : `${number(ratio, 1)}% ${t('overview.summary_storage_used')} ${devices.length} ${t('overview.devices_count')} · ${liveServices}/${svcList.length} ${t('overview.summary_services_active')} · ${t('overview.summary_runtime_ready')}.`;
  return `<section class="health-verdict ${attention ? 'is-attention' : ''}" role="status"><div class="health-verdict-copy"><div class="health-verdict-meta">${badge(attention ? (s.runtime?.state === 'ready' ? 'blocked' : s.runtime?.state) : 'ready')}<span>${e(s.source === 'preview' ? t('overview.sample_telemetry') : t('overview.live_verdict'))}</span></div><h2>${e(title)}</h2><p>${e(summary)}</p></div><div class="health-verdict-actions"><a class="button secondary" href="#/admin/cluster">${e(t('overview.cluster_health'))}</a><a class="button secondary" href="#/admin/volumes">${e(t('overview.view_disks'))}</a></div></section>`;
}

export function overview(
  s,
  state = {},
) {
  const {
    minutes = 15,
    overviewDevicePage = 1,
    overviewServicePage = 1,
    erasureStatus = null,
    clusterSnapshot = null,
  } = state || {};
  const v = s.volume,
    p = s.performance,
    m = s.memory,
    used = bytes(v.committed_bytes),
    rss = bytes(m.rss_bytes, true),
    ratio = percent(v.committed_bytes, v.capacity_bytes);
  const totalIops =
    p.read_iops !== null && p.write_iops !== null ? p.read_iops + p.write_iops : null;
  const history =
    minutes === 360 ? s.history_six_hours || [] : minutes === 60 ? s.history_hour || [] : s.history;
  const compressionRatio =
    s.analysis?.stored_payload_bytes > 0
      ? `${number(s.analysis.unique_logical_bytes / s.analysis.stored_payload_bytes, 2)}×`
      : '—';
  const dedupRatio =
    s.analysis?.unique_logical_bytes > 0
      ? `${number(s.analysis.referenced_logical_bytes / s.analysis.unique_logical_bytes, 2)}×`
      : '—';
  const runtimeMeta = keyValueList([
    [
      `${t('overview.writer')} / ${t('overview.read_views')} / ${t('overview.waiters')}`,
      `${number(s.runtime.transactions)} · ${number(s.runtime.read_views)} · ${number(s.runtime.write_waiters)}`,
      { mono: true },
    ],
    [
      `${t('overview.catalog_compression')} / ${t('overview.catalog_dedup')}`,
      `${e(compressionRatio)} · ${e(dedupRatio)}`,
      { mono: true },
    ],
    [t('overview.generation'), e(v.generation), { mono: true }],
  ]);
  const usageSpaces = Array.isArray(s.storage_usage) ? s.storage_usage : [];
  const usageSummary = resolveUsageSummary(usageSpaces, s.storage_usage_summary);
  const totalLogical =
    typeof usageSummary?.total_logical_bytes === 'number' &&
    Number.isFinite(usageSummary.total_logical_bytes)
      ? usageSummary.total_logical_bytes
      : null;
  const kindTruncated = (kind) => usageSpaces.some((sp) => sp.kind === kind && sp.truncated === true);
  const spaceTotalCount =
    (usageSummary?.bucket_count ?? 0) +
    (usageSummary?.share_count ?? 0) +
    (usageSummary?.registry_count ?? 0);
  const logicalPct = (val) =>
    typeof val === 'number' && totalLogical !== null && totalLogical > 0
      ? percent(val, totalLogical)
      : 0;
  const usageOverviewHtml = `<section class="panel overview-usage-panel"><div class="panel-heading"><div class="panel-title"><h2>${e(t('usage.title'))}</h2>${usageSummary?.truncated ? `<span class="badge outline">${e(t('usage.truncated_short'))}</span>` : ''}</div><a class="text-button" href="#/admin/volumes">${e(t('usage.view_breakdown'))} ${icon('chevron')}</a></div><div class="panel-body"><div class="overview-usage-grid"><div class="overview-usage-item"><span>${e(t('usage.total_logical'))}</span><strong class="mono">${e(formatUsageBytes(usageSummary?.total_logical_bytes, usageSummary?.truncated === true))}</strong><small>${totalLogical === null ? e(t('usage.unmeasured')) : `${e(number(spaceTotalCount || usageSpaces.length))} ${e(t('usage.spaces_count'))}`}</small></div><div class="overview-usage-item"><span>${e(t('usage.buckets_logical'))}</span><strong class="mono">${e(formatUsageBytes(usageSummary?.bucket_logical_bytes, kindTruncated('bucket')))}</strong><small>${e(number(usageSummary?.bucket_count ?? 0))} ${e(t('usage.buckets_count'))}</small><progress class="progress" max="100" value="${logicalPct(usageSummary?.bucket_logical_bytes)}" aria-label="${e(t('usage.buckets_logical'))}"></progress></div><div class="overview-usage-item"><span>${e(t('usage.shares_logical'))}</span><strong class="mono">${e(formatUsageBytes(usageSummary?.share_logical_bytes, kindTruncated('share')))}</strong><small>${e(number(usageSummary?.share_count ?? 0))} ${e(t('usage.shares_count'))}</small><progress class="progress" max="100" value="${logicalPct(usageSummary?.share_logical_bytes)}" aria-label="${e(t('usage.shares_logical'))}"></progress></div><div class="overview-usage-item"><span>${e(t('usage.registry_logical'))}</span><strong class="mono">${e(formatUsageBytes(usageSummary?.registry_logical_bytes, kindTruncated('registry')))}</strong><small>${e(number(usageSummary?.registry_count ?? 0))} ${e(t('usage.repos_count'))}</small><progress class="progress" max="100" value="${logicalPct(usageSummary?.registry_logical_bytes)}" aria-label="${e(t('usage.registry_logical'))}"></progress></div><div class="overview-usage-item"><span>${e(t('usage.physical_committed'))}</span><strong class="mono">${byteText(v.committed_bytes)}</strong><small>${number(ratio, 1)}% ${e(t('overview.used_of'))} ${byteText(v.capacity_bytes)}</small><progress class="progress" max="100" value="${ratio}" aria-label="${e(t('usage.physical_committed'))}"></progress></div></div>${usageSummary?.truncated ? `<p class="overview-usage-note muted">${e(t('usage.truncated_note'))}</p>` : ''}</div></section>`;
  return `${healthVerdict(s, ratio)}<div class="metric-grid">${metric(
    e(t('overview.committed')),
    used.value,
    used.unit,
    `<strong>${number(ratio, 1)}%</strong><span>${e(t('overview.used_of'))} ${byteText(v.capacity_bytes)}</span><progress class="progress" max="100" value="${ratio}" aria-label="${e(t('overview.committed'))}"></progress>`,
    'disk',
  )}${metric(
    e(t('overview.store_ops')),
    number(totalIops),
    totalIops === null ? '' : 'ops/s',
    totalIops === null
      ? e(t('overview.not_instrumented'))
      : `${icon('arrow-down')}<strong>${number(p.read_iops)}</strong><span>${e(t('overview.read'))}</span><span>·</span><strong>${number(p.write_iops)}</strong><span>${e(t('overview.write'))}</span>`,
    'activity',
  )}${metric(
    e(t('overview.latency')),
    latency(p.p99_ms),
    p.p99_ms === null ? '' : 'ms',
    p.p50_ms === null
      ? e(t('overview.no_completed_ops'))
      : `${e(t('overview.typical_p50'))} <strong>${latency(p.p50_ms)} ms</strong><span>·</span>p95 <strong>${latency(p.p95_ms)} ms</strong>`,
    'activity',
  )}${metric(
    e(t('overview.memory')),
    rss.value,
    rss.unit,
    m.rss_bytes === null
      ? `${e(t('overview.rss_unavailable'))} · ${e(t('overview.accounted'))} ${byteText(m.accounted_bytes)}`
      : `<strong>${e(t('overview.target_idle'))}</strong><span>· ${e(s.source === 'preview' ? t('overview.sample') : t('overview.measured_rss'))}</span>`,
    'grid',
  )}</div>
  <div class="overview-charts"><section class="panel io-panel"><div class="panel-heading"><div><h2>${e(t('overview.store_ops'))}</h2></div><div class="segmented" role="group" aria-label="${e(t('overview.time_range'))}">${[15, 60, 360].map((n) => `<button data-range="${n}" class="${minutes === n ? 'active' : ''}" aria-pressed="${minutes === n}">${n === 15 ? '15m' : n === 60 ? '1h' : '6h'}</button>`).join('')}</div></div><div class="panel-body"><div class="io-summary"><div class="io-summary-values"><div><span>${icon('arrow-down')}${e(t('overview.read'))}</span><strong>${number(p.read_iops)}<small>ops/s</small></strong></div><div><span>${icon('arrow-up')}${e(t('overview.write'))}</span><strong>${number(p.write_iops)}<small>ops/s</small></strong></div></div><div class="legend"><span><i class="legend-mark"></i>${e(t('overview.read'))}</span><span><i class="legend-mark secondary"></i>${e(t('overview.write'))}</span></div></div>${ioChart(history, minutes, s.captured_at_ms)}<div class="chart-footer"><span class="chart-note">${e(s.source === 'preview' ? t('overview.sample_data') : t('overview.chart_note'))}</span></div></div></section>
  <section class="panel capacity-panel"><div class="panel-heading"><div><h2>${e(t('overview.capacity'))}</h2></div>${icon('disk')}</div><div class="panel-body"><div><div class="capacity-total">${bytes(v.capacity_bytes).value}<span>${bytes(v.capacity_bytes).unit}</span></div><div class="capacity-legend"><span><i class="square"></i>${e(t('overview.committed'))} ${number(ratio, 1)}%</span><span><i class="square empty"></i>${e(t('overview.unwritten'))}</span></div></div><div class="capacity-bars">${capacityBars(s.devices)}</div><div class="capacity-row"><span>${e(t('overview.committed'))}</span><strong>${byteText(v.committed_bytes)}</strong></div><div class="capacity-row"><span>${e(t('overview.unwritten_range'))}</span><strong>${byteText(Math.max(0, v.capacity_bytes - v.committed_bytes))}</strong></div><div class="capacity-row"><span>${e(t('overview.devices'))}</span><strong>${s.devices.length} ${e(t('overview.devices_count'))}</strong></div></div></section></div>
  ${usageOverviewHtml}
  ${erasureAutoBanner(erasureStatus, s, clusterSnapshot)}
  <div class="overview-bottom"><section class="panel device-panel"><div class="panel-heading"><div><h2>${e(t('overview.devices'))} <span class="muted">${s.devices.length}</span></h2></div><a class="text-button" href="#/admin/volumes">${e(t('overview.view_all'))} ${icon('chevron')}</a></div>${deviceTable(s.devices, { compact: true, page: overviewDevicePage, scope: 'OverviewDevices', pageSize: 4 })}</section><section class="panel"><div class="panel-heading"><div><h2>${e(t('overview.services'))}</h2></div></div>${services(s.services, { page: overviewServicePage, scope: 'OverviewServices', pageSize: 4 })}<div class="health-note">${runtimeMeta}</div></section></div>`;
}
