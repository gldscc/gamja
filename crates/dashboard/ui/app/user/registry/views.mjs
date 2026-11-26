import { escapeHtml as e, byteText, icon } from '../../format.mjs';
import { t } from '../../i18n.mjs';
import { pageWindow, pagedSurface } from '../../controls/pagination.mjs';
import { registryPath } from '../navigation.mjs';
import { foldPanel, keyValueList, pagedTable } from '../../views/primitives.mjs';
import {
  domainUsageTotals,
  findSpaceUsage,
  usageRowMeta,
  usageSummaryStrip,
} from '../views.mjs';

const quote = (value) => `'${value.replaceAll("'", "'\\''")}'`;

function remove(image, label) {
  return `<button class="icon-button file-action" data-registry-delete="${e(encodeURIComponent(JSON.stringify({ reference: image.reference, revision: image.revision })))}" aria-label="${e(label)}" title="${e(label)}">${icon('trash')}</button>`;
}

export function repositories(page, usage = null) {
  if (!page.configured)
    return `<section class="panel">${pagedSurface({ size: 'lg', bodyHtml: `<div class="empty-state">${e(t('registry.not_configured', 'No registry configured'))}</div>` })}</section>`;
  const { logicalBytes: totalRegBytes } = domainUsageTotals(
    usage,
    'registry',
    page.items.length,
  );
  const rowsHtml = page.items
    .map((repo) => {
      const spaceUsage = findSpaceUsage(usage, 'registry', repo);
      const usageHtml = usageRowMeta(spaceUsage, totalRegBytes, 'usage.images_unit');
      return `<tr><td class="navigation-cell"><a class="listing-link" href="${e(registryPath(repo))}">${icon('package')}<span>${e(repo)}</span>${usageHtml ? `<span class="listing-link-meta">${usageHtml}</span>` : ''}${icon('chevron')}</a></td></tr>`;
    })
    .join('');
  const emptyMsg = page.can_catalog
    ? t('registry.no_repos', 'No accessible repositories')
    : t('registry.open_by_name', 'Open a repository by name');
  const stripHtml = usageSummaryStrip({
    kind: 'registry',
    usage,
    count: page.items.length,
    logicalLabelKey: 'usage.registry_logical',
    itemsLabelKey: 'usage.images',
    countLabelKey: 'usage.repos_count',
    ariaLabelKey: 'usage.registry_usage',
  });
  return `${stripHtml}<section class="panel"><div class="panel-heading"><h2>${e(t('registry.repositories', 'Repositories'))}</h2></div>${pagedTable({
    headHtml: `<tr><th>${e(t('user.name', 'Name'))}</th></tr>`,
    bodyHtml: rowsHtml,
    emptyHtml: e(emptyMsg),
    size: 'lg',
  })}</section>`;
}

export function images(page, repo, manifests = false) {
  const tagsLabel = t('registry.tags', 'Tags');
  const manifestsLabel = t('registry.manifests', 'Manifests');
  const itemsHtml = page.items.length
    ? `<div class="registry-list">${page.items.map((image) => `<div class="registry-image-row"><a class="listing-link" href="${e(registryPath(repo, image.reference))}">${icon('package')}<span class="registry-ref">${e(image.reference)}<small class="mono">${e(image.digest)}</small></span><span class="registry-media">${e(image.media_type)}</span><span class="registry-size">${byteText(image.manifest_bytes)}<small>${e(t('registry.manifest_size', 'Manifest size'))}</small></span>${icon('chevron')}</a>${page.can_delete ? remove(image, manifests ? t('registry.delete_manifest', 'Delete manifest') : t('registry.delete_tag', 'Delete tag')) : ''}</div>`).join('')}</div>`
    : `<div class="empty-state">${e(page.can_pull ? t('registry.no_images', 'No images') : t('registry.pull_required', 'Pull permission required to list images'))}</div>`;
  return `<section class="panel"><div class="panel-heading"><h2>${e(manifests ? manifestsLabel : tagsLabel)}</h2><div class="segmented" role="group" aria-label="${e(t('registry.view', 'Registry view'))}"><button data-registry-mode="tags" class="${manifests ? '' : 'selected'}" aria-pressed="${!manifests}">${e(tagsLabel)}</button><button data-registry-mode="manifests" class="${manifests ? 'selected' : ''}" aria-pressed="${manifests}">${e(manifestsLabel)}</button></div></div>${pagedSurface({ bodyHtml: itemsHtml, size: 'lg' })}</section>`;
}

function table(title, scope, items, page, head, row) {
  const p = pageWindow(items.length, page, 10);
  return `<section class="panel registry-section"><div class="panel-heading"><h2>${e(title)}</h2></div>${pagedTable({
    headHtml: head,
    bodyHtml: items.slice(p.start, p.end).map(row).join(''),
    emptyHtml: e(t('registry.not_available', 'Not available')),
    scope,
    pageInfo: p,
    size: 'md',
  })}</section>`;
}

export function detail(page, { layerPage = 1, platformPage = 1 } = {}) {
  const m = page.manifest;
  const rows = [
    [t('registry.digest', 'Digest'), e(m.image.digest), { mono: true }],
    [t('registry.media_type', 'Media type'), e(m.image.media_type), { mono: true }],
    [
      t('registry.image_size', 'Image size'),
      m.image_bytes === null ? '—' : byteText(m.image_bytes),
      { mono: true },
    ],
    [t('registry.manifest_size', 'Manifest size'), byteText(m.image.manifest_bytes), { mono: true }],
    [t('registry.image_created', 'Image created'), e(m.created || '—'), { mono: true }],
    [t('registry.artifact_type', 'Artifact type'), e(m.artifact_type || '—'), { mono: true }],
    [t('registry.subject', 'Subject'), e(m.subject || '—'), { mono: true }],
  ];
  let preview = m.manifest_preview;
  if (!m.manifest_truncated) {
    try {
      preview = JSON.stringify(JSON.parse(preview), null, 2);
    } catch {}
  }
  const annotationRows = Object.entries(m.annotations || {}).map(([k, v]) => [k, e(v)]);
  const annotationsFold = foldPanel({
    summaryLeft: e(t('registry.annotations', 'Annotations')),
    className: 'registry-section',
    bodyHtml: annotationRows.length
      ? keyValueList(annotationRows)
      : `<div class="empty-state">${e(t('registry.no_annotations', 'No annotations'))}</div>`,
  });
  const manifestFold = foldPanel({
    summaryLeft: e(
      m.manifest_truncated
        ? t('registry.manifest_preview', 'Manifest preview')
        : t('registry.manifest', 'Manifest'),
    ),
    className: 'registry-section',
    bodyHtml: `<pre class="registry-manifest">${e(preview)}</pre>${m.manifest_truncated ? `<p class="muted registry-note">${e(t('registry.preview_limit', 'Preview limited to 64 KiB.'))}</p>` : ''}`,
  });

  return `<section class="panel"><div class="panel-heading"><h2>${e(t('registry.image', 'Image'))}</h2>${page.can_delete ? remove(m.image, m.image.reference.startsWith('sha256:') ? t('registry.delete_manifest', 'Delete manifest') : t('registry.delete_tag', 'Delete tag')) : ''}</div>${keyValueList(rows, 'registry-facts')}</section>${table(t('registry.platforms', 'Platforms'), 'Platforms', m.platforms, platformPage, `<tr><th>${e(t('registry.os', 'OS'))}</th><th>${e(t('registry.arch', 'Architecture'))}</th><th>${e(t('registry.variant', 'Variant'))}</th></tr>`, (p) => `<tr><td>${e(p.os)}</td><td>${e(p.architecture)}</td><td>${e(p.variant || '—')}</td></tr>`)}${table(t('registry.layers', 'Layers'), 'Layers', m.layers, layerPage, `<tr><th>${e(t('registry.digest', 'Digest'))}</th><th>${e(t('user.size', 'Size'))}</th><th>${e(t('registry.media_type', 'Media type'))}</th></tr>`, (l) => `<tr><td class="mono">${e(l.digest)}</td><td>${byteText(l.size)}</td><td>${e(l.media_type)}</td></tr>`)}${m.descriptors_truncated ? `<p class="muted registry-note">${e(t('registry.descriptors_truncated', 'First 128 descriptors shown.'))}</p>` : ''}${annotationsFold}${manifestFold}`;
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
    ...(page.can_pull
      ? [{ title: 'Pull', id: 'registry-pull', value: `${login(page.pull_aliases)}\ndocker pull ${ref}` }]
      : []),
    ...(page.can_push
      ? [
          {
            title: 'Push',
            id: 'registry-push',
            value: `${login(page.push_aliases)}\ndocker tag "$LOCAL_IMAGE" ${target}\ndocker push ${target}`,
          },
        ]
      : []),
  ];
}

export function commands(page, repo, reference) {
  const rows = registryConnectCommands(page, repo, reference);
  if (!rows.length) return '';
  const block = ({ title, id, value }) =>
    `<div class="mount-heading"><strong>${e(t(title === 'Pull' ? 'registry.pull' : 'registry.push', title))}</strong><button class="text-button" data-registry-copy="${e(id)}">${e(t('registry.copy', 'Copy'))}</button></div><pre id="${e(id)}">${e(value)}</pre>`;
  return foldPanel({
    summaryLeft: e(t('registry.push_pull', 'Push / pull')),
    className: 'registry-section registry-commands',
    bodyClass: 'panel-body',
    bodyHtml: `<p class="muted">${e(t('registry.cli_note', 'CLI authentication uses an external OIDC ID token.'))}</p>${rows.map(block).join('')}`,
  });
}
