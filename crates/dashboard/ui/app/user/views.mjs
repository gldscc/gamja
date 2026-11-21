import { lifecycleButton } from './containers/main.mjs';
import { itemActions } from './files/actions.mjs';
import { escapeHtml as e, byteText, icon } from '../format.mjs';
import { bucketPath, pathSegments } from './navigation.mjs';
import { pageWindow, pagination } from '../controls/pagination.mjs';
export function buckets(names, query = '', page = 1, records = []) {
  const shown = names.filter((name) =>
    name.toLocaleLowerCase('en').includes(query.toLocaleLowerCase('en')),
  );
  const p = pageWindow(shown.length, page);
  return `<section class="panel bucket-panel"><div class="panel-heading"><h2>Buckets <span class="listing-count">(${shown.length})</span></h2></div><div class="table-wrap"><table><thead><tr><th>Name</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${
    shown
      .slice(p.start, p.end)
      .map(
        (name) =>
          `<tr><td class="navigation-cell"><a class="listing-link" href="${e(bucketPath(name))}">${icon('bucket')}<span>${e(name)}</span>${icon('chevron')}</a></td><td>${lifecycleButton(records.find((r) => r.name === name))}</td></tr>`,
      )
      .join('') ||
    `<tr><td><div class="empty-state">${names.length ? 'No matching buckets' : 'No accessible buckets'}</div></td></tr>`
  }</tbody></table></div>${pagination('Buckets', p)}</section>`;
}
export function objects(page, prefix = '', bucket = '') {
  const folders = page.prefixes || [];
  const marker = prefix.endsWith('/')
    ? page.objects.find((o) => o.key === prefix && o.size === 0)
    : null;
  const rows = page.objects.filter((o) => o !== marker);
  return `<section class="panel object-panel"><div class="panel-heading"><h2>Objects</h2><div class="object-heading-actions"><span class="listing-count">${folders.length + rows.length} shown · ${byteText(rows.reduce((n, o) => n + o.size, 0))}</span>${marker ? itemActions({ ...marker, name: prefix, kind: 'prefix-marker', can_replace: false, can_copy: false, can_move: false }, marker.key) : ''}</div></div>${prefix ? `<div class="object-prefix"><span>Prefix</span><strong class="mono">${e(prefix)}</strong></div>` : ''}<div class="table-wrap"><table><thead><tr><th>Name</th><th>Size</th><th>Modified (UTC)</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${folders.map((folder) => `<tr><td colspan="4" class="navigation-cell"><a class="listing-link" href="${e(bucketPath(bucket, folder))}">${icon('folder')}<span>${e(folder.slice(prefix.length))}</span>${icon('chevron')}</a></td></tr>`).join('')}${rows.map((o) => `<tr><td class="user-key">${icon('disk')}<span>${e(o.key.slice(prefix.length) || o.key)}</span></td><td class="mono">${byteText(o.size)}</td><td class="mono">${e(modified(o.modified_unix_seconds))}</td><td><div class="file-row-actions">${o.version ? `<a class="icon-button file-action" href="/console/api/user/objects/download?${e(new URLSearchParams({ share: bucket, path: o.key, version: o.version }).toString())}" title="Download" aria-label="Download ${e(o.key)}">${icon('download')}</a>` : ''}${itemActions({ ...o, name: o.key }, o.key)}</div></td></tr>`).join('') || (folders.length ? '' : '<tr><td colspan="4"><div class="empty-state">No matching objects</div></td></tr>')}</tbody></table></div></section>`;
}
export function breadcrumbs(bucket, prefix = '') {
  const crumbs = pathSegments(prefix);
  const root = prefix ? `<a href="${e(bucketPath(bucket))}">${e(bucket)}</a>` : `<span aria-current="page">${e(bucket)}</span>`;
  return ['<a href="#/buckets">Buckets</a>', root, ...crumbs.map(({ path, label }, i) =>
    i === crumbs.length - 1 ? `<span aria-current="page">${e(label)}</span>` : `<a href="${e(bucketPath(bucket, path))}">${e(label)}</a>`,
  )].join('<span aria-hidden="true">/</span>');
}
export function account(session) {
  const expires = new Date(session.expires_at * 1000);
  return `<section class="panel user-account"><div class="key-values"><div><span>Identity</span><strong>${e(session.principal || '—')}</strong></div><div><span>Role</span><strong>${session.is_admin ? 'Admin console access' : 'User'}</strong></div><div><span>Mapped roles</span><strong class="mono">${e(session.role || (session.principal === 'admin' && session.role === null && session.is_admin ? 'Local admin' : 'No roles'))}</strong></div><div><span>Session expires</span><strong class="mono">${Number.isFinite(expires.valueOf()) ? e(expires.toISOString()) : '—'}</strong></div></div></section>`;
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
  return `<details class="panel share-connection"><summary>Connect via S3</summary><div class="panel-body"><div class="key-values"><div><span>Endpoint</span><strong class="mono">${e(endpoint)}</strong></div></div><div class="mount-heading"><span>AWS CLI</span><button type="button" class="text-button" data-copy-mount>Copy command</button></div><pre id="user-mount-command">${e(command)}</pre></div></details>`;
}

export function s3ConnectCommand(endpoint, bucket) {
  const quote = (value) => `'${value.replaceAll("'", "'\\''")}'`;
  return `aws --endpoint-url ${quote(endpoint)} s3 ls ${quote(`s3://${bucket}/`)}`;
}
