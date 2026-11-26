import { lifecycleButton } from '../containers/main.mjs';
import { itemActions } from './actions.mjs';
import { escapeHtml as e, byteText, icon } from '../../format.mjs';
import { t } from '../../i18n.mjs';
import { pageWindow, pagedSurface } from '../../controls/pagination.mjs';
import { filePath, pathSegments } from '../navigation.mjs';
import { foldPanel, keyValueList, pagedTable } from '../../views/primitives.mjs';
import {
  domainUsageTotals,
  findSpaceUsage,
  usageInspectorCard,
  usageRowMeta,
  usageSummaryStrip,
} from '../views.mjs';

export function shares(items, query = '', page = 1, records = [], range = null, usage = null) {
  const filtered = items.filter((s) =>
    `${s.name} ${s.host}`.toLowerCase().includes(query.toLowerCase()),
  );
  const p = pageWindow(filtered.length, page);
  const targets = range?.spaces?.files?.targets || [];
  const { logicalBytes: totalShareBytes } = domainUsageTotals(usage, 'share', items.length);
  const rowsHtml = filtered
    .slice(p.start, p.end)
    .map((s) => {
      const scope = targets.find((tg) => tg.id === s.id);
      const tip = scope
        ? [...scope.allow_patterns, ...scope.deny_patterns.map((d) => `deny ${d}`)].join(' · ')
        : '';
      const scopeBadge = scope
        ? `<span class="badge ${scope.read_only ? 'outline' : ''}"${tip ? ` data-tooltip="${e(tip)}"` : ''}>${e(t(scope.read_only ? 'user.readonly' : 'user.readwrite'))}</span>`
        : '';
      const spaceUsage =
        findSpaceUsage(usage, 'share', s.id) || findSpaceUsage(usage, 'share', s.name);
      const usageHtml = usageRowMeta(spaceUsage, totalShareBytes, 'usage.files_unit');
      return `<tr><td class="navigation-cell"><a class="listing-link" href="${e(filePath(s.id))}">${icon('folder')}<span>${e(s.name)}<small class="share-endpoint">NFSv4.0 · ${e(s.host)}:${s.port}${s.read_only ? ` · ${e(t('user.readonly'))}` : ''}</small></span><span class="listing-link-meta">${usageHtml}${scopeBadge}</span>${icon('chevron')}</a></td><td>${lifecycleButton(records.find((r) => r.id === s.id))}</td></tr>`;
    })
    .join('');
  const stripHtml = usageSummaryStrip({
    kind: 'share',
    usage,
    count: items.length,
    logicalLabelKey: 'usage.shares_logical',
    itemsLabelKey: 'usage.files',
    countLabelKey: 'usage.shares_count',
    ariaLabelKey: 'usage.share_usage',
  });
  return `${stripHtml}<section class="panel"><div class="panel-heading"><h2>${e(t('user.shares'))} <span class="listing-count">(${filtered.length})</span></h2></div>${pagedTable({
    headHtml: `<tr><th>${e(t('user.name', 'Name'))}</th><th><span class="sr-only">${e(t('user.actions', 'Actions'))}</span></th></tr>`,
    bodyHtml: rowsHtml,
    emptyHtml: e(t('user.no_accessible_shares', 'No accessible file shares in your permission range')),
    scope: 'File shares',
    pageInfo: p,
    size: 'lg',
  })}</section>`;
}

export function directory(page, share, path = '', opts = {}) {
  const entryRows = page.entries
    .map((n) => {
      const child = path ? `${path}/${n.name}` : n.name;
      if (n.kind === 'directory')
        return `<tr><td colspan="5" class="navigation-cell"><div class="file-entry-row"><a class="listing-link" href="${e(filePath(share.id, child))}">${icon('folder')}<span>${e(n.name)}/</span>${icon('chevron')}</a>${itemActions(n, child)}</div></td></tr>`;
      const url = new URLSearchParams({ share: share.id, path: child, version: n.version });
      const modified = new Date(n.modified_unix_seconds * 1000);
      return `<tr><td><div class="user-key">${icon(n.kind === 'symlink' ? 'external' : 'disk')}<span>${e(n.name)}${n.kind === 'symlink' ? ' ↗' : ''}</span></div></td><td class="mono">${byteText(n.size)}</td><td class="mono">${Number.isFinite(modified.valueOf()) ? e(modified.toISOString().replace('T', ' ').replace('.000Z', '')) : '—'}</td><td class="mono">${e((n.mode & 0o7777).toString(8))} / ${n.uid} / ${n.gid}</td><td><div class="file-row-actions">${n.kind === 'file' ? `<a class="icon-button file-action" href="/console/api/user/files/download?${e(url.toString())}" aria-label="Download ${e(n.name)}" title="${e(t('user.download', 'Download'))}">${icon('download')}</a>` : ''}${itemActions(n, child)}</div></td></tr>`;
    })
    .join('');
  const tableBody = `<div class="table-wrap"><table><thead><tr><th>${e(t('user.name', 'Name'))}</th><th>${e(t('user.size', 'Size'))}</th><th>${e(t('user.modified_utc', 'Modified (UTC)'))}</th><th>${e(t('user.mode_uid_gid', 'Mode / UID / GID'))}</th><th><span class="sr-only">${e(t('user.actions', 'Actions'))}</span></th></tr></thead><tbody>${entryRows}</tbody></table></div>${entryRows ? '' : `<div class="empty-state">${e(t('user.empty_dir', 'This directory is empty'))}</div>`}`;
  const tablePanel = `<section class="panel"><div class="panel-heading"><h2>${e(t('user.files'))}</h2><span class="listing-count">${page.entries.length} ${e(t('user.shown', 'shown'))}${page.read_only ? ` · ${e(t('user.readonly'))}` : ''}</span></div>${pagedSurface({ bodyHtml: tableBody, size: 'lg' })}</section>`;
  if (!opts.inspector) return tablePanel;
  const shareUsage =
    findSpaceUsage(opts.usage, 'share', share.id) ||
    findSpaceUsage(opts.usage, 'share', share.name);
  const usageCard = usageInspectorCard({
    titleKey: 'usage.share_usage',
    itemsLabelKey: 'usage.files',
    space: shareUsage,
  });
  const nfsCard = connection(share);
  const davCard = davConnection(share, opts.davEndpoint, path);
  return `<div class="user-explorer-grid"><div class="user-explorer-main">${tablePanel}${opts.uploadsHtml || ''}</div><aside class="user-inspector-rail" aria-label="${e(t('user.mount_connections', 'Mount and client connections'))}">${usageCard}${nfsCard}${davCard}</aside></div>`;
}

export function fileBreadcrumbs(share, path = '') {
  const crumbs = pathSegments(path);
  const root = path
    ? `<a href="${e(filePath(share.id))}">${e(share.name)}</a>`
    : `<span aria-current="page">${e(share.name)}</span>`;
  return [
    `<a href="#/files">${e(t('user.shares'))}</a>`,
    root,
    ...crumbs.map(({ path, label }, i) =>
      i === crumbs.length - 1
        ? `<span aria-current="page">${e(label)}</span>`
        : `<a href="${e(filePath(share.id, path))}">${e(label)}</a>`,
    ),
  ].join('<span aria-hidden="true">/</span>');
}

const quote = (value) => `'${value.replaceAll("'", "'\\''")}'`;

export function nfsMountCommand(share) {
  const host =
    share.host.includes(':') && !share.host.startsWith('[') ? `[${share.host}]` : share.host;
  return `sudo mkdir -p ${quote(`/mnt/${share.id}`)}\nsudo mount -t nfs -o vers=4.0,proto=tcp,sec=sys,port=${share.port}${share.read_only ? ',ro' : ''} ${quote(`${host}:${share.export_path || '/'}`)} ${quote(`/mnt/${share.id}`)}`;
}

export function connection(share) {
  const host =
    share.host.includes(':') && !share.host.startsWith('[') ? `[${share.host}]` : share.host;
  const mount = nfsMountCommand(share);
  return foldPanel({
    summaryLeft: e(t('user.connect_nfs')),
    className: 'share-connection',
    bodyClass: 'panel-body',
    bodyHtml: `${keyValueList([
      [t('user.endpoint', 'Endpoint'), `${e(host)}:${share.port}`, { mono: true }],
      [t('user.protocol', 'Protocol'), 'NFSv4.0 · AUTH_SYS'],
    ])}<div class="mount-heading"><span>Linux</span><button type="button" class="text-button" data-copy-mount>${e(t('user.copy_command', 'Copy command'))}</button></div><pre id="user-mount-command">${e(mount)}</pre><p class="muted">${e(t('user.nfs_note', 'The host must be allowed by the export. NFS uses POSIX UID/GID permissions.'))}</p>`,
  });
}

export function davConnection(share, endpoint, path = '') {
  if (!endpoint) return '';
  const address = webdavAddress(share, endpoint, path);
  return foldPanel({
    summaryLeft: e(t('user.connect_dav')),
    className: 'share-connection',
    bodyClass: 'panel-body',
    bodyHtml: `${keyValueList([
      [t('user.protocol', 'Protocol'), 'WebDAV'],
      [t('user.authentication', 'Authentication'), 'OIDC · RBAC'],
    ])}<div class="mount-heading"><span>URL</span><button type="button" class="text-button" data-copy-dav>${e(t('user.copy_url', 'Copy URL'))}</button></div><pre id="user-dav-url">${e(address)}</pre><button class="button secondary" type="button" data-dav-credentials>${e(t('user.create_credentials', 'Create credentials'))}</button><p class="muted">${e(t('user.dav_note', 'Create a short-lived credential for native clients. Use oidc as the username. Bearer OIDC tokens are also accepted.'))}</p>`,
  });
}

export function webdavAddress(share, endpoint, path = '') {
  const suffix = path ? path.split('/').map(encodeURIComponent).join('/') + '/' : '';
  return `${endpoint}${encodeURIComponent(share.id)}/${suffix}`;
}

export function webdavConnectCommand(address) {
  return `curl --user oidc --request PROPFIND --header 'Depth: 0' ${quote(address)}`;
}
