import { escapeHtml as e, byteText, icon } from '../../format.mjs';
import { pageWindow, pagination } from '../../controls/pagination.mjs';
import { registryPath } from '../navigation.mjs';
const quote = (value) => `'${value.replaceAll("'", "'\\''")}'`;
function remove(image, label) {
  return `<button class="icon-button file-action" data-registry-delete="${e(encodeURIComponent(JSON.stringify({ reference: image.reference, revision: image.revision })))}" aria-label="${e(label)}" title="${e(label)}">${icon('trash')}</button>`;
}
export function repositories(page) {
  if (!page.configured)
    return '<section class="panel"><div class="empty-state">No registry configured</div></section>';
  return `<section class="panel"><div class="panel-heading"><h2>Repositories</h2></div><div class="table-wrap"><table><thead><tr><th>Name</th></tr></thead><tbody>${page.items.map((repo) => `<tr><td class="navigation-cell"><a class="listing-link" href="${e(registryPath(repo))}">${icon('package')}<span>${e(repo)}</span>${icon('chevron')}</a></td></tr>`).join('') || `<tr><td><div class="empty-state">${page.can_catalog ? 'No accessible repositories' : 'Open a repository by name'}</div></td></tr>`}</tbody></table></div></section>`;
}
export function images(page, repo, manifests = false) {
  return `<section class="panel"><div class="panel-heading"><h2>${manifests ? 'Manifests' : 'Tags'}</h2><div class="segmented" role="group" aria-label="Registry view"><button data-registry-mode="tags" class="${manifests ? '' : 'selected'}" aria-pressed="${!manifests}">Tags</button><button data-registry-mode="manifests" class="${manifests ? 'selected' : ''}" aria-pressed="${manifests}">Manifests</button></div></div><div class="registry-list">${page.items.map((image) => `<div class="registry-image-row"><a class="listing-link" href="${e(registryPath(repo, image.reference))}">${icon('package')}<span class="registry-ref">${e(image.reference)}<small class="mono">${e(image.digest)}</small></span><span class="registry-media">${e(image.media_type)}</span><span class="registry-size">${byteText(image.manifest_bytes)}<small>Manifest size</small></span>${icon('chevron')}</a>${page.can_delete ? remove(image, manifests ? 'Delete manifest' : 'Delete tag') : ''}</div>`).join('') || `<div class="empty-state">${page.can_pull ? 'No images' : 'Pull permission required to list images'}</div>`}</div></section>`;
}
function table(title, scope, items, page, head, row) {
  const p = pageWindow(items.length, page, 10);
  return `<section class="panel registry-section"><div class="panel-heading"><h2>${title}</h2></div><div class="table-wrap"><table><thead>${head}</thead><tbody>${items.slice(p.start, p.end).map(row).join('') || '<tr><td colspan="3"><div class="empty-state">Not available</div></td></tr>'}</tbody></table></div>${pagination(scope, p)}</section>`;
}
export function detail(page, { layerPage = 1, platformPage = 1 } = {}) {
  const m = page.manifest;
  const rows = [
    ['Digest', m.image.digest],
    ['Media type', m.image.media_type],
    ['Image size', m.image_bytes === null ? '—' : byteText(m.image_bytes)],
    ['Manifest size', byteText(m.image.manifest_bytes)],
    ['Image created', m.created || '—'],
    ['Artifact type', m.artifact_type || '—'],
    ['Subject', m.subject || '—'],
  ];
  let preview = m.manifest_preview;
  if (!m.manifest_truncated) {
    try {
      preview = JSON.stringify(JSON.parse(preview), null, 2);
    } catch {}
  }
  return `<section class="panel"><div class="panel-heading"><h2>Image</h2>${page.can_delete ? remove(m.image, m.image.reference.startsWith('sha256:') ? 'Delete manifest' : 'Delete tag') : ''}</div><div class="key-values registry-facts">${rows.map(([k, v]) => `<div><span>${k}</span><strong class="mono">${e(v)}</strong></div>`).join('')}</div></section>${table('Platforms', 'Platforms', m.platforms, platformPage, '<tr><th>OS</th><th>Architecture</th><th>Variant</th></tr>', (p) => `<tr><td>${e(p.os)}</td><td>${e(p.architecture)}</td><td>${e(p.variant || '—')}</td></tr>`)}${table('Layers', 'Layers', m.layers, layerPage, '<tr><th>Digest</th><th>Size</th><th>Media type</th></tr>', (l) => `<tr><td class="mono">${e(l.digest)}</td><td>${byteText(l.size)}</td><td>${e(l.media_type)}</td></tr>`)}${m.descriptors_truncated ? '<p class="muted registry-note">First 128 descriptors shown.</p>' : ''}<details class="panel registry-section"><summary>Annotations</summary><div class="key-values">${
    Object.entries(m.annotations)
      .map(([k, v]) => `<div><span>${e(k)}</span><strong>${e(v)}</strong></div>`)
      .join('') || '<div class="empty-state">No annotations</div>'
  }</div></details><details class="panel registry-section"><summary>Manifest${m.manifest_truncated ? ' preview' : ''}</summary><pre class="registry-manifest">${e(preview)}</pre>${m.manifest_truncated ? '<p class="muted registry-note">Preview limited to 64 KiB.</p>' : ''}</details>`;
}
export function registryConnectCommands(page, repo, reference) {
  if (!page.endpoint || (!page.can_pull && !page.can_push)) return [];
  let host;
  try {
    host = new URL(page.endpoint).host;
  } catch {
    return [];
  }
  const ref = reference
    ? quote(`${host}/${repo}${reference.startsWith('sha256:') ? '@' : ':'}${reference}`)
    : `${quote(`${host}/${repo}`)}:"$IMAGE_TAG"`;
  const target = `${quote(`${host}/${repo}`)}:"$IMAGE_TAG"`;
  const login = (aliases) =>
    `printf '%s' "$OIDC_ID_TOKEN" | docker login ${quote(host)} --username ${aliases?.length ? quote(aliases[0]) : '"$REGISTRY_ROLE"'} --password-stdin`;
  return [
    ...(page.can_pull ? [{ title: 'Pull', id: 'registry-pull', value: `${login(page.pull_aliases)}\ndocker pull ${ref}` }] : []),
    ...(page.can_push ? [{ title: 'Push', id: 'registry-push', value: `${login(page.push_aliases)}\ndocker tag "$LOCAL_IMAGE" ${target}\ndocker push ${target}` }] : []),
  ];
}

export function commands(page, repo, reference) {
  const rows = registryConnectCommands(page, repo, reference);
  if (!rows.length) return '';
  const block = ({ title, id, value }) =>
    `<div class="mount-heading"><strong>${title}</strong><button class="text-button" data-registry-copy="${id}">Copy</button></div><pre id="${id}">${e(value)}</pre>`;
  return `<details class="panel registry-section registry-commands"><summary>Push / pull</summary><div class="panel-body"><p class="muted">CLI authentication uses an external OIDC ID token.</p>${rows.map(block).join('')}</div></details>`;
}
