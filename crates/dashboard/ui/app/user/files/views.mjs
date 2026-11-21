import { lifecycleButton } from '../containers/main.mjs';
import { itemActions } from './actions.mjs';
import { escapeHtml as e, byteText, icon } from '../../format.mjs';
import { pageWindow, pagination } from '../../controls/pagination.mjs';
import { filePath, pathSegments } from '../navigation.mjs';
export function shares(items, query = '', page = 1, records = []) {
  const filtered = items.filter((s) =>
    `${s.name} ${s.host}`.toLowerCase().includes(query.toLowerCase()),
  );
  const p = pageWindow(filtered.length, page);
  return `<section class="panel"><div class="panel-heading"><h2>File shares <span class="listing-count">(${filtered.length})</span></h2></div><div class="table-wrap"><table><thead><tr><th>Name</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${
    filtered
      .slice(p.start, p.end)
      .map(
        (s) =>
          `<tr><td class="navigation-cell"><a class="listing-link" href="${e(filePath(s.id))}">${icon('folder')}<span>${e(s.name)}<small class="share-endpoint">NFSv4.0 · ${e(s.host)}:${s.port}${s.read_only ? ' · Read-only' : ''}</small></span>${icon('chevron')}</a></td><td>${lifecycleButton(records.find((r) => r.id === s.id))}</td></tr>`,
      )
      .join('') || '<tr><td><div class="empty-state">No accessible file shares</div></td></tr>'
  }</tbody></table></div>${pagination('File shares', p)}</section>`;
}
export function directory(page, share, path = '') {
  return `<section class="panel"><div class="panel-heading"><h2>Files</h2><span class="listing-count">${page.entries.length} shown${page.read_only ? ' · Read-only' : ''}</span></div><div class="table-wrap"><table><thead><tr><th>Name</th><th>Size</th><th>Modified (UTC)</th><th>Mode / UID / GID</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${
    page.entries
      .map((n) => {
        const child = path ? `${path}/${n.name}` : n.name;
        if (n.kind === 'directory')
          return `<tr><td colspan="5" class="navigation-cell"><div class="file-entry-row"><a class="listing-link" href="${e(filePath(share.id, child))}">${icon('folder')}<span>${e(n.name)}/</span>${icon('chevron')}</a>${itemActions(n, child)}</div></td></tr>`;
        const url = new URLSearchParams({ share: share.id, path: child, version: n.version });
        const modified = new Date(n.modified_unix_seconds * 1000);
        return `<tr><td><div class="user-key">${icon(n.kind === 'symlink' ? 'external' : 'disk')}<span>${e(n.name)}${n.kind === 'symlink' ? ' ↗' : ''}</span></div></td><td class="mono">${byteText(n.size)}</td><td class="mono">${Number.isFinite(modified.valueOf()) ? e(modified.toISOString().replace('T', ' ').replace('.000Z', '')) : '—'}</td><td class="mono">${e((n.mode & 0o7777).toString(8))} / ${n.uid} / ${n.gid}</td><td><div class="file-row-actions">${n.kind === 'file' ? `<a class="icon-button file-action" href="/console/api/user/files/download?${e(url.toString())}" aria-label="Download ${e(n.name)}" title="Download">${icon('download')}</a>` : ''}${itemActions(n, child)}</div></td></tr>`;
      })
      .join('') ||
    '<tr><td colspan="5"><div class="empty-state">This directory is empty</div></td></tr>'
  }</tbody></table></div></section>`;
}
export function fileBreadcrumbs(share, path = '') {
  const crumbs = pathSegments(path);
  const root = path ? `<a href="${e(filePath(share.id))}">${e(share.name)}</a>` : `<span aria-current="page">${e(share.name)}</span>`;
  return ['<a href="#/files">File shares</a>', root, ...crumbs.map(({ path, label }, i) =>
    i === crumbs.length - 1 ? `<span aria-current="page">${e(label)}</span>` : `<a href="${e(filePath(share.id, path))}">${e(label)}</a>`,
  )].join('<span aria-hidden="true">/</span>');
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
  return `<details class="panel share-connection"><summary>Connect via NFS</summary><div class="panel-body"><div class="key-values"><div><span>Endpoint</span><strong class="mono">${e(host)}:${share.port}</strong></div><div><span>Protocol</span><strong>NFSv4.0 · AUTH_SYS</strong></div></div><div class="mount-heading"><span>Linux</span><button type="button" class="text-button" data-copy-mount>Copy command</button></div><pre id="user-mount-command">${e(mount)}</pre><p class="muted">The host must be allowed by the export. NFS uses POSIX UID/GID permissions.</p></div></details>`;
}

export function davConnection(share, endpoint, path = '') {
  if (!endpoint) return '';
  const address = webdavAddress(share, endpoint, path);
  return `<details class="panel share-connection"><summary>Connect via WebDAV</summary><div class="panel-body"><div class="key-values"><div><span>Protocol</span><strong>WebDAV</strong></div><div><span>Authentication</span><strong>OIDC · RBAC</strong></div></div><div class="mount-heading"><span>URL</span><button class="text-button" type="button" data-copy-dav>Copy URL</button></div><pre id="user-dav-url">${e(address)}</pre><button class="button secondary" type="button" data-dav-credentials>Create credentials</button><p class="muted">Create a short-lived credential for native clients. Use <span class="mono">oidc</span> as the username. Bearer OIDC tokens are also accepted.</p></div></details>`;
}

export function webdavAddress(share, endpoint, path = '') {
  const suffix = path ? path.split('/').map(encodeURIComponent).join('/') + '/' : '';
  return `${endpoint}${encodeURIComponent(share.id)}/${suffix}`;
}

export function webdavConnectCommand(address) {
  return `curl --user oidc --request PROPFIND --header 'Depth: 0' ${quote(address)}`;
}
