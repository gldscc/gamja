import { lifecycleButton } from './containers/main.mjs';
import { itemActions } from './files/actions.mjs';
import { escapeHtml as e, byteText, icon, number, percent } from '../format.mjs';
import { t } from '../i18n.mjs';
import { bucketPath, pathSegments } from './navigation.mjs';
import { pageWindow, pagedSurface } from '../controls/pagination.mjs';
import { foldPanel, keyValueList, pagedTable, summaryBar } from '../views/primitives.mjs';

const ACCESS_KEYS = {
  full_admin: 'tier.full_admin',
  scoped_admin: 'tier.scoped_admin',
  scoped_editor: 'tier.scoped_editor',
  read_only: 'tier.read_only',
  restricted: 'tier.restricted',
};

const TARGET_MODE_KEYS = {
  full: 'user.full_access',
  read_write: 'user.readwrite',
  read_only: 'user.readonly',
};

export function formatTierLabel(level) {
  return ACCESS_KEYS[level] ? t(ACCESS_KEYS[level]) : t('access.role_user', 'User');
}

function targetModeLabel(mode) {
  return TARGET_MODE_KEYS[mode] ? t(TARGET_MODE_KEYS[mode]) : mode;
}

function formatPattern(raw = '') {
  const parts = String(raw).split(':');
  return parts.length >= 3 ? parts.slice(2).join(':') : raw;
}

export function rangeStrip() {
  return '';
}

export function renderProfilePopover(session, { admin = false } = {}) {
  if (!session) return '';
  const vr = session.viewer_range;
  if (!admin && !vr && !session.role && !session.provider) return '';
  const provider = (vr?.provider || session.provider || (admin ? 'local' : 'session')).toUpperCase();
  const roles =
    session.role ||
    (vr?.roles?.length ? vr.roles.join(', ') : admin ? t('nav.admin', 'Admin') : t('user.no_roles', 'No roles'));
  const groups = vr?.groups?.length ? vr.groups.join(', ') : t('user.none', 'None');
  const rows = [
    [t('user.provider', 'Provider'), provider, true],
    ...(admin
      ? []
      : [
          [
            t('user.directory', 'Directory'),
            vr?.scim_managed
              ? vr.scim_active
                ? t('access.status.active', 'Active')
                : t('user.suspended', 'Suspended')
              : t('user.direct_sso', 'Direct SSO'),
            false,
          ],
        ]),
    [t('user.roles', 'Roles'), roles, true],
    [t('user.groups', 'Groups'), groups, true],
  ];
  const foot = admin
    ? t('user.popover_admin_foot', 'Click to inspect account & viewer range')
    : t('user.popover_user_foot', 'Click to inspect full viewer range');
  return `${rows
    .map(
      ([label, value, mono]) =>
        `<div class="user-popover-row"><span>${e(label)}</span><strong${mono ? ' class="mono"' : ''}>${e(value)}</strong></div>`,
    )
    .join('')}<div class="user-popover-foot">${e(foot)}</div>`;
}

export function syncProfileRail(session, { prefix = 'user', admin = false } = {}) {
  if (typeof document === 'undefined') return;
  const el = (suffix) => document.getElementById(`${prefix}-${suffix}`);
  const principalEl = el('rail-principal');
  const identityEl = el('identity');
  const avatarEl = el('avatar');
  const tierEl = admin ? null : el('rail-tier');
  const popoverEl = el('profile-popover');

  if (!session) {
    if (principalEl) principalEl.textContent = t('user.account', 'Account');
    else if (identityEl) identityEl.textContent = '';
    if (popoverEl) {
      popoverEl.hidden = true;
      popoverEl.innerHTML = '';
    }
    return;
  }

  const vr = session.viewer_range;
  const displayName = vr?.display_name || session.principal || t('user.account', 'Account');
  if (principalEl) principalEl.textContent = displayName;
  else if (identityEl) identityEl.textContent = session.principal || t('user.account', 'Account');
  if (avatarEl) avatarEl.textContent = (displayName.trim()[0] || 'A').toUpperCase();
  if (tierEl) tierEl.textContent = vr ? formatTierLabel(vr.access_level) : t('access.role_user', 'User');
  if (popoverEl) {
    const html = renderProfilePopover(session, { admin });
    popoverEl.innerHTML = html;
    popoverEl.hidden = !html;
  }
}

function isFiniteNonNeg(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

export function formatUsageBytes(value, truncated = false) {
  return isFiniteNonNeg(value) ? `${truncated ? '≥ ' : ''}${byteText(value)}` : '—';
}

export function formatUsageCount(value, truncated = false) {
  return isFiniteNonNeg(value) ? `${truncated ? '≥ ' : ''}${number(value)}` : '—';
}

export function findSpaceUsage(usage, kind, idOrName) {
  const spaces = Array.isArray(usage?.spaces) ? usage.spaces : [];
  return (
    spaces.find((s) => s.kind === kind && (s.id === idOrName || s.name === idOrName)) || null
  );
}

export function domainUsageTotals(usage, kind, fallbackCount = 0) {
  const summary = usage?.summary || null;
  const spaces = (Array.isArray(usage?.spaces) ? usage.spaces : []).filter(
    (s) => s.kind === kind,
  );
  const summaryBytesKey =
    kind === 'bucket'
      ? 'bucket_logical_bytes'
      : kind === 'share'
        ? 'share_logical_bytes'
        : 'registry_logical_bytes';
  const summaryCountKey =
    kind === 'bucket' ? 'bucket_count' : kind === 'share' ? 'share_count' : 'registry_count';
  const measuredBytes = spaces.filter((s) => isFiniteNonNeg(s.logical_bytes));
  const logicalBytes = isFiniteNonNeg(summary?.[summaryBytesKey])
    ? summary[summaryBytesKey]
    : measuredBytes.length
      ? measuredBytes.reduce((sum, s) => sum + s.logical_bytes, 0)
      : null;
  const measuredItems = spaces.filter((s) => isFiniteNonNeg(s.item_count));
  const itemCount = measuredItems.length
    ? measuredItems.reduce((sum, s) => sum + s.item_count, 0)
    : summary && summary[summaryCountKey] === 0 && isFiniteNonNeg(summary[summaryBytesKey])
      ? 0
      : null;
  const spaceCount = isFiniteNonNeg(summary?.[summaryCountKey])
    ? summary[summaryCountKey]
    : fallbackCount;
  const truncated = spaces.length
    ? spaces.some((s) => s.truncated === true)
    : Boolean(summary?.truncated);
  return { logicalBytes, itemCount, spaceCount, truncated, spaces };
}

export function usageSummaryStrip({
  kind,
  usage,
  count = 0,
  logicalLabelKey,
  itemsLabelKey,
  countLabelKey,
  ariaLabelKey,
}) {
  const { logicalBytes, itemCount, spaceCount, truncated } = domainUsageTotals(
    usage,
    kind,
    count,
  );
  const sizeText = formatUsageBytes(logicalBytes, truncated);
  const itemsText = formatUsageCount(itemCount, truncated);
  const truncBadge = truncated
    ? `<span class="badge outline" data-tooltip="${e(t('usage.truncated_note'))}">${e(t('usage.truncated_short'))}</span>`
    : '';
  const unmeasuredSub =
    logicalBytes === null ? `<small>${e(t('usage.unmeasured'))}</small>` : '';
  return `<section class="panel user-usage-strip" aria-label="${e(t(ariaLabelKey))}"><div class="user-usage-strip-grid"><div class="user-usage-stat"><span class="user-usage-stat-head"><span>${e(t(logicalLabelKey))}</span>${truncBadge}</span><strong class="mono tabular">${e(sizeText)}</strong>${unmeasuredSub}</div><div class="user-usage-stat"><span>${e(t(itemsLabelKey))}</span><strong class="mono tabular">${e(itemsText)}</strong></div><div class="user-usage-stat"><span>${e(t(countLabelKey))}</span><strong class="mono tabular">${e(number(spaceCount))}</strong></div></div>${truncated ? `<p class="user-usage-note">${e(t('usage.truncated_note'))}</p>` : ''}</section>`;
}

export function usageRowMeta(space, totalBytes, unitKey) {
  if (!space) return '';
  const bytesText = formatUsageBytes(space.logical_bytes, space.truncated);
  const countText = isFiniteNonNeg(space.item_count)
    ? `${space.truncated ? '≥ ' : ''}${number(space.item_count)} ${t(unitKey)}`
    : '';
  const shareVal =
    isFiniteNonNeg(space.logical_bytes) && isFiniteNonNeg(totalBytes) && totalBytes > 0
      ? Number(percent(space.logical_bytes, totalBytes).toFixed(1))
      : null;
  const tip = space.truncated ? ` data-tooltip="${e(t('usage.truncated_note'))}"` : '';
  return `<span class="listing-usage"${tip}><span class="listing-usage-values"><strong class="mono tabular">${e(bytesText)}</strong>${countText ? `<small class="mono tabular">${e(countText)}</small>` : ''}</span>${shareVal !== null ? `<progress class="progress listing-usage-bar" max="100" value="${shareVal}" aria-label="${e(t('usage.share_of_total'))}"></progress>` : ''}</span>`;
}

export function usageInspectorCard({ titleKey, itemsLabelKey, space }) {
  const rows = [
    [
      t('usage.logical_bytes'),
      e(formatUsageBytes(space?.logical_bytes, space?.truncated)),
      { mono: true },
    ],
    isFiniteNonNeg(space?.stored_bytes)
      ? [
          t('usage.stored_bytes'),
          e(formatUsageBytes(space.stored_bytes, space?.truncated)),
          { mono: true },
        ]
      : null,
    [t(itemsLabelKey), e(formatUsageCount(space?.item_count, space?.truncated)), { mono: true }],
  ];
  return `<section class="panel user-inspector-card user-usage-card"><div class="panel-heading"><h3>${e(t(titleKey))}</h3>${space?.truncated ? `<span class="badge outline" data-tooltip="${e(t('usage.truncated_note'))}">${e(t('usage.truncated_short'))}</span>` : ''}</div>${keyValueList(rows)}${space?.truncated ? `<p class="muted user-usage-card-note">${e(t('usage.truncated_note'))}</p>` : ''}</section>`;
}

function usageKindLabel(kind) {
  if (kind === 'bucket') return t('usage.kind.bucket');
  if (kind === 'share') return t('usage.kind.share');
  if (kind === 'registry') return t('usage.kind.registry');
  return kind || '—';
}

function accountUsageSection(usage, usagePage = 1) {
  const summary = usage?.summary || null;
  const spaces = Array.isArray(usage?.spaces) ? usage.spaces : [];
  const bucketTotals = domainUsageTotals(usage, 'bucket', 0);
  const shareTotals = domainUsageTotals(usage, 'share', 0);
  const regTotals = domainUsageTotals(usage, 'registry', 0);
  const measuredTotal = spaces
    .filter((s) => isFiniteNonNeg(s.logical_bytes))
    .reduce((sum, s) => sum + s.logical_bytes, 0);
  const totalLogical = isFiniteNonNeg(summary?.total_logical_bytes)
    ? summary.total_logical_bytes
    : spaces.some((s) => isFiniteNonNeg(s.logical_bytes))
      ? measuredTotal
      : null;
  const totalTrunc = Boolean(summary?.truncated || spaces.some((s) => s.truncated === true));

  const tiles = summaryBar(
    [
      {
        label: t('usage.total_logical'),
        valueHtml: `<span class="mono tabular">${e(formatUsageBytes(totalLogical, totalTrunc))}</span>`,
        subHtml:
          totalLogical === null
            ? e(t('usage.unmeasured'))
            : totalTrunc
              ? e(t('usage.truncated_short'))
              : `${e(number(spaces.length))} ${e(t('usage.spaces_count'))}`,
      },
      {
        label: t('usage.buckets_logical'),
        valueHtml: `<span class="mono tabular">${e(formatUsageBytes(bucketTotals.logicalBytes, bucketTotals.truncated))}</span>`,
        subHtml: `${e(number(bucketTotals.spaceCount))} ${e(t('usage.buckets_count'))}`,
      },
      {
        label: t('usage.shares_logical'),
        valueHtml: `<span class="mono tabular">${e(formatUsageBytes(shareTotals.logicalBytes, shareTotals.truncated))}</span>`,
        subHtml: `${e(number(shareTotals.spaceCount))} ${e(t('usage.shares_count'))}`,
      },
      {
        label: t('usage.registry_logical'),
        valueHtml: `<span class="mono tabular">${e(formatUsageBytes(regTotals.logicalBytes, regTotals.truncated))}</span>`,
        subHtml: `${e(number(regTotals.spaceCount))} ${e(t('usage.repos_count'))}`,
      },
    ],
    'user-usage-summary-bar',
  );

  const p = pageWindow(spaces.length, usagePage, 6);
  const shareDenom = isFiniteNonNeg(totalLogical) && totalLogical > 0 ? totalLogical : measuredTotal;
  const rowsHtml = spaces
    .slice(p.start, p.end)
    .map((s) => {
      const pct =
        isFiniteNonNeg(s.logical_bytes) && shareDenom > 0
          ? percent(s.logical_bytes, shareDenom)
          : null;
      const pctLabel = pct !== null ? `${number(pct, 1)}%` : '—';
      const pctBar =
        pct !== null
          ? `<progress class="progress listing-usage-bar" max="100" value="${Number(pct.toFixed(1))}" aria-label="${e(t('usage.share_of_total'))}"></progress>`
          : '';
      const nameClass = s.kind === 'share' ? '' : ' class="mono"';
      return `<tr><td${nameClass}>${e(s.name || s.id)}</td><td><span class="badge${s.read_only ? ' outline' : ''}">${e(usageKindLabel(s.kind))}</span></td><td class="mono tabular">${e(formatUsageBytes(s.logical_bytes, s.truncated))}</td><td class="mono tabular">${e(formatUsageCount(s.item_count, s.truncated))}</td><td><div class="usage-share-cell"><span class="mono tabular">${e(pctLabel)}</span>${pctBar}</div></td></tr>`;
    })
    .join('');

  const tablePanel = `<section class="panel user-usage-breakdown"><div class="panel-heading"><h2>${e(t('usage.breakdown'))}</h2>${totalTrunc ? `<span class="badge outline" data-tooltip="${e(t('usage.truncated_note'))}">${e(t('usage.truncated_short'))}</span>` : ''}</div>${pagedTable({
    headHtml: `<tr><th>${e(t('usage.name'))}</th><th>${e(t('usage.kind'))}</th><th>${e(t('usage.logical_bytes'))}</th><th>${e(t('usage.items'))}</th><th>${e(t('usage.share'))}</th></tr>`,
    bodyHtml: rowsHtml,
    emptyHtml: e(usage ? t('usage.no_spaces') : t('usage.unavailable')),
    scope: 'AccountUsage',
    pageInfo: p,
    size: 'sm',
  })}${totalTrunc ? `<p class="user-usage-note">${e(t('usage.truncated_note'))}</p>` : ''}</section>`;

  return `<div class="user-usage-section">${tiles}${tablePanel}</div>`;
}

export function buckets(names, query = '', page = 1, records = [], range = null, usage = null) {
  const shown = names.filter((name) =>
    name.toLocaleLowerCase('en').includes(query.toLocaleLowerCase('en')),
  );
  const p = pageWindow(shown.length, page);
  const targets = range?.spaces?.buckets?.targets || [];
  const { logicalBytes: totalBucketBytes } = domainUsageTotals(usage, 'bucket', names.length);
  const emptyBody = names.length
    ? t('user.no_matching_buckets', 'No matching buckets')
    : t('user.no_accessible_buckets', 'No accessible buckets');
  const rowsHtml = shown
    .slice(p.start, p.end)
    .map((name) => {
      const scope = targets.find((tg) => tg.name === name);
      const tip = scope
        ? [...scope.allow_patterns, ...scope.deny_patterns.map((d) => `deny ${d}`)].join(' · ')
        : '';
      const pill = scope
        ? `<span class="badge ${scope.read_only ? 'outline' : ''}"${tip ? ` data-tooltip="${e(tip)}"` : ''}>${e(targetModeLabel(scope.access) || t('user.permitted', 'Permitted'))}</span>`
        : '';
      const spaceUsage = findSpaceUsage(usage, 'bucket', name);
      const usageHtml = usageRowMeta(spaceUsage, totalBucketBytes, 'usage.objects_unit');
      return `<tr><td class="navigation-cell"><a class="listing-link" href="${e(bucketPath(name))}">${icon('bucket')}<span>${e(name)}</span><span class="listing-link-meta">${usageHtml}${pill}</span>${icon('chevron')}</a></td><td>${lifecycleButton(records.find((r) => r.name === name))}</td></tr>`;
    })
    .join('');
  const stripHtml = usageSummaryStrip({
    kind: 'bucket',
    usage,
    count: names.length,
    logicalLabelKey: 'usage.buckets_logical',
    itemsLabelKey: 'usage.objects',
    countLabelKey: 'usage.buckets_count',
    ariaLabelKey: 'usage.bucket_usage',
  });
  return `${stripHtml}<section class="panel bucket-panel"><div class="panel-heading"><h2>${e(t('user.buckets'))} <span class="listing-count">(${shown.length})</span></h2></div>${pagedTable({
    headHtml: `<tr><th>${e(t('user.name', 'Name'))}</th><th><span class="sr-only">${e(t('user.actions', 'Actions'))}</span></th></tr>`,
    bodyHtml: rowsHtml,
    emptyHtml: e(emptyBody),
    scope: 'Buckets',
    pageInfo: p,
    size: 'lg',
  })}</section>`;
}

export function objects(page, prefix = '', bucket = '', opts = {}) {
  const folders = page.prefixes || [];
  const marker = prefix.endsWith('/')
    ? page.objects.find((o) => o.key === prefix && o.size === 0)
    : null;
  const rows = page.objects.filter((o) => o !== marker);
  const roBadge =
    page.can_upload === false ? ` <span class="badge outline">${e(t('user.readonly'))}</span>` : '';
  const folderRows = folders
    .map(
      (folder) =>
        `<tr><td colspan="4" class="navigation-cell"><a class="listing-link" href="${e(bucketPath(bucket, folder))}">${icon('folder')}<span>${e(folder.slice(prefix.length))}</span>${icon('chevron')}</a></td></tr>`,
    )
    .join('');
  const objectRows = rows
    .map(
      (o) =>
        `<tr><td class="user-key">${icon('disk')}<span>${e(o.key.slice(prefix.length) || o.key)}</span></td><td class="mono">${byteText(o.size)}</td><td class="mono">${e(modified(o.modified_unix_seconds))}</td><td><div class="file-row-actions">${o.version ? `<a class="icon-button file-action" href="/console/api/user/objects/download?${e(new URLSearchParams({ share: bucket, path: o.key, version: o.version }).toString())}" title="${e(t('user.download', 'Download'))}" aria-label="Download ${e(o.key)}">${icon('download')}</a>` : ''}${itemActions({ ...o, name: o.key }, o.key)}</div></td></tr>`,
    )
    .join('');
  const hasEntries = Boolean(folderRows || objectRows);
  const tableBody = `<div class="table-wrap"><table><thead><tr><th>${e(t('user.name', 'Name'))}</th><th>${e(t('user.size', 'Size'))}</th><th>${e(t('user.modified_utc', 'Modified (UTC)'))}</th><th><span class="sr-only">${e(t('user.actions', 'Actions'))}</span></th></tr></thead><tbody>${folderRows}${objectRows}</tbody></table></div>${hasEntries ? '' : `<div class="empty-state">${e(t('user.no_matching_objects', 'No matching objects'))}</div>`}`;
  const tablePanel = `<section class="panel object-panel"><div class="panel-heading"><h2>${e(t('user.objects'))}${roBadge}</h2><div class="object-heading-actions"><span class="listing-count">${folders.length + rows.length} ${e(t('user.shown', 'shown'))} · ${byteText(rows.reduce((n, o) => n + o.size, 0))}</span>${marker ? itemActions({ ...marker, name: prefix, kind: 'prefix-marker', can_replace: false, can_copy: false, can_move: false }, marker.key) : ''}</div></div>${prefix ? `<div class="object-prefix"><span>${e(t('user.prefix', 'Prefix'))}</span><strong class="mono">${e(prefix)}</strong></div>` : ''}${pagedSurface({ bodyHtml: tableBody, size: 'lg' })}</section>`;
  if (!opts.inspector) return tablePanel;
  const bucketUsage = findSpaceUsage(opts.usage, 'bucket', bucket);
  const usageCard = usageInspectorCard({
    titleKey: 'usage.bucket_usage',
    itemsLabelKey: 'usage.objects',
    space: bucketUsage,
  });
  const s3Card = objectConnection(opts.endpoint, bucket);
  return `<div class="user-explorer-grid"><div class="user-explorer-main">${tablePanel}${opts.uploadsHtml || ''}</div><aside class="user-inspector-rail" aria-label="${e(t('user.connections', 'Connection commands'))}">${usageCard}${s3Card}</aside></div>`;
}

export function breadcrumbs(bucket, prefix = '') {
  const crumbs = pathSegments(prefix);
  const root = prefix
    ? `<a href="${e(bucketPath(bucket))}">${e(bucket)}</a>`
    : `<span aria-current="page">${e(bucket)}</span>`;
  return [
    `<a href="#/buckets">${e(t('user.buckets'))}</a>`,
    root,
    ...crumbs.map(({ path, label }, i) =>
      i === crumbs.length - 1
        ? `<span aria-current="page">${e(label)}</span>`
        : `<a href="${e(bucketPath(bucket, path))}">${e(label)}</a>`,
    ),
  ].join('<span aria-hidden="true">/</span>');
}

function rangeTargetCard(title, space, { monoName = false, usage = null, kind = '' } = {}) {
  const rows = space.targets
    .map((tg) => {
      const spaceUsage = kind
        ? findSpaceUsage(usage, kind, tg.id || tg.name) || findSpaceUsage(usage, kind, tg.name)
        : null;
      const usagePill = spaceUsage
        ? `<span class="range-usage-value mono tabular"${spaceUsage.truncated ? ` data-tooltip="${e(t('usage.truncated_note'))}"` : ''}>${e(formatUsageBytes(spaceUsage.logical_bytes, spaceUsage.truncated))}</span>`
        : '';
      return `<div class="range-target-row"><div class="range-target-row-head"><strong${monoName ? ' class="mono"' : ''}>${e(tg.name)}</strong><span class="range-target-meta">${usagePill}<span class="badge">${e(targetModeLabel(tg.access))}</span></span></div><div class="inspector-patterns">${tg.allow_patterns.map((p) => `<span class="range-chip mono" title="${e(p)}">${e(formatPattern(p))}</span>`).join('')}${tg.deny_patterns.map((p) => `<span class="range-chip is-deny mono" title="deny ${e(p)}">deny ${e(formatPattern(p))}</span>`).join('')}</div></div>`;
    })
    .join('');
  return `<article class="range-domain-card"><div class="range-domain-head"><h3>${e(title)}</h3><span class="badge ${space.accessible ? '' : 'outline'}">${space.count}</span></div><div class="range-target-list">${rows || `<div class="empty-state">${e(t('user.no_access', 'No access'))}</div>`}</div></article>`;
}

export function account(session, { rulePage = 1, usage = null, usagePage = 1 } = {}) {
  const expires = new Date(session.expires_at * 1000);
  const vr = session.viewer_range;
  const identityRows = [
    [t('user.account', 'Account'), e(vr?.display_name || session.principal || '—')],
    vr?.email ? [t('user.email', 'Email'), e(vr.email), { mono: true }] : null,
    [t('user.provider', 'Provider'), e((vr?.provider || session.provider || 'session').toUpperCase()), { mono: true }],
    [
      t('user.directory', 'Directory'),
      e(
        vr?.scim_managed
          ? vr.scim_active
            ? t('user.scim_active', 'SCIM active')
            : t('user.suspended', 'Suspended')
          : t('user.direct_sso', 'Direct SSO'),
      ),
    ],
    [
      t('user.expires', 'Expires'),
      Number.isFinite(expires.valueOf()) ? e(expires.toISOString()) : '—',
      { mono: true },
    ],
  ];
  const identityCard = `<section class="panel user-account"><div class="panel-heading"><h2>${e(t('user.identity'))}</h2></div>${keyValueList(identityRows)}</section>`;

  const rolesText =
    session.role ||
    (session.principal === 'admin' && session.role === null && session.is_admin
      ? t('login.local', 'Local admin')
      : t('user.none', 'None'));
  const groupsText = vr?.groups?.length ? vr.groups.join(', ') : t('user.none', 'None');
  const rolesCard = `<section class="panel user-account"><div class="panel-heading"><h2>${e(t('user.access'))}</h2></div>${keyValueList([
    [t('user.tier', 'Tier'), e(formatTierLabel(vr?.access_level))],
    [t('user.roles', 'Roles'), e(rolesText), { mono: true, title: session.role || '' }],
    [t('user.groups', 'Groups'), e(groupsText), { mono: true, title: vr?.groups?.join(', ') || '' }],
  ])}</section>`;

  const usageSection = accountUsageSection(usage, usagePage);

  if (!vr) {
    return usage
      ? `<div class="user-account-layout">${identityCard}${usageSection}</div>`
      : identityCard;
  }

  const bucketCard = rangeTargetCard(t('user.buckets'), vr.spaces.buckets, {
    monoName: true,
    usage,
    kind: 'bucket',
  });
  const filesCard = rangeTargetCard(t('user.shares'), vr.spaces.files, {
    usage,
    kind: 'share',
  });
  const reg = vr.spaces.registry;
  const regTotals = domainUsageTotals(usage, 'registry', 0);
  const regUsagePill =
    regTotals.logicalBytes !== null
      ? `<span class="range-usage-value mono tabular"${regTotals.truncated ? ` data-tooltip="${e(t('usage.truncated_note'))}"` : ''}>${e(formatUsageBytes(regTotals.logicalBytes, regTotals.truncated))}</span>`
      : '';
  const regCard = `<article class="range-domain-card"><div class="range-domain-head"><h3>${e(t('user.registry'))}</h3><span class="range-target-meta">${regUsagePill}<span class="badge ${reg.accessible ? '' : 'outline'}">${reg.accessible ? (reg.can_push ? e(t('user.readwrite')) : e(t('user.readonly'))) : e(t('user.no_access', 'No access'))}</span></span></div><div class="inspector-patterns">${(reg.patterns || []).map((p) => `<span class="range-chip mono">${e(p)}</span>`).join('')}</div></article>`;

  const ruleP = pageWindow(vr.effective_rules.length, rulePage, 6);
  const rulesSection = vr.effective_rules.length
    ? foldPanel({
        summaryLeft: `${e(t('user.policy_rules'))} (${vr.effective_rules.length})`,
        className: 'tech-details',
        bodyHtml: pagedTable({
          headHtml: `<tr><th>${e(t('user.rule.resource', 'Resource'))}</th><th>${e(t('user.rule.action', 'Action'))}</th><th>${e(t('user.rule.object', 'Object'))}</th><th>${e(t('user.rule.effect', 'Effect'))}</th><th>${e(t('user.rule.source', 'Source'))}</th></tr>`,
          bodyHtml: vr.effective_rules
            .slice(ruleP.start, ruleP.end)
            .map(
              (r) =>
                `<tr><td class="mono">${e(r.resource)}</td><td class="mono">${e(r.action)}</td><td class="mono">${e(r.object)}</td><td><span class="badge ${r.effect === 'deny' ? 'outline' : 'dark'}">${e(r.effect)}</span></td><td class="mono">${e(r.source)}</td></tr>`,
            )
            .join(''),
          emptyHtml: e(t('access.no_rules')),
          scope: 'AccountRules',
          pageInfo: ruleP,
          size: 'sm',
        }),
      })
    : '';

  return `<div class="user-account-layout"><div class="user-account-top">${identityCard}${rolesCard}</div><div class="range-matrix-grid">${bucketCard}${filesCard}${regCard}</div>${usageSection}${rulesSection}</div>`;
}

function modified(seconds) {
  if (seconds === null || seconds === undefined) return '—';
  const date = new Date(seconds * 1000);
  return Number.isFinite(date.valueOf())
    ? date.toISOString().replace('T', ' ').replace('.000Z', '')
    : '—';
}

export function objectConnection(endpoint, bucket) {
  if (!endpoint) return '';
  const command = s3ConnectCommand(endpoint, bucket);
  return foldPanel({
    summaryLeft: e(t('user.connect_s3')),
    className: 'share-connection',
    bodyClass: 'panel-body',
    bodyHtml: `${keyValueList([[t('user.endpoint', 'Endpoint'), e(endpoint), { mono: true }]])}<div class="mount-heading"><span>AWS CLI</span><button type="button" class="text-button" data-copy-mount>${e(t('user.copy_command', 'Copy command'))}</button></div><pre id="user-mount-command">${e(command)}</pre>`,
  });
}

export function s3ConnectCommand(endpoint, bucket) {
  const quote = (value) => `'${value.replaceAll("'", "'\\''")}'`;
  return `aws --endpoint-url ${quote(endpoint)} s3 ls ${quote(`s3://${bucket}/`)}`;
}
