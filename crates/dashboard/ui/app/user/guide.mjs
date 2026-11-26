import * as api from '../api.mjs';
import { escapeHtml as e, icon } from '../format.mjs';
import { t } from '../i18n.mjs';
import { enhanceSelects } from '../controls/select.mjs';
import { filePath, registryPath } from './navigation.mjs';
import { s3ConnectCommand } from './views.mjs';
import { nfsMountCommand, webdavAddress, webdavConnectCommand } from './files/views.mjs';
import { registryConnectCommands } from './registry/views.mjs';

export function guideResources(catalog, files, registry) {
  const shares = (files?.shares || []).filter((share) => share.id);
  const davAllowed = new Set(files?.webdav_shares || []);
  return {
    s3: catalog?.endpoint ? (catalog.buckets || []).map((name) => ({ id: name, name })) : [],
    nfs: shares.filter(
      (share) =>
        share.host && Number.isInteger(share.port) && share.port > 0 && share.port <= 65535,
    ),
    webdav: files?.webdav_endpoint ? shares.filter((share) => davAllowed.has(share.id)) : [],
    registry:
      registry?.configured === true &&
      (registry.items?.length > 0 || registry.can_connect === true),
  };
}

function section(id, label, symbol, href, fields, note) {
  return `<section class="guide-connection"><h3><a href="${e(href)}">${icon(symbol)}${e(label)}</a></h3><p>${e(note)}</p>${fields}<div data-guide-output="${e(id)}"></div></section>`;
}

function select(id, label, choices, preferred) {
  return `<label for="guide-${e(id)}">${e(label)}</label><select id="guide-${e(id)}" data-guide-select="${e(id)}">${choices
    .map(
      ({ id: value, name }) =>
        `<option value="${e(value)}"${preferred === value ? ' selected' : ''}>${e(name)}</option>`,
    )
    .join('')}</select>`;
}

function copyField(title, value) {
  return `<div class="guide-copy"><div class="mount-heading"><span>${e(title)}</span><button type="button" class="button secondary" data-guide-copy aria-label="Copy ${e(title)}">${e(t('op.copy', 'Copy'))}</button></div><pre class="mono">${e(value)}</pre></div>`;
}

export function createGuide() {
  const dialog = document.getElementById('user-guide');
  const content = document.getElementById('user-guide-connections');
  const status = document.getElementById('user-guide-status');
  let opening, lookup, model, credentials;
  const output = (id) => content.querySelector(`[data-guide-output="${id}"]`);

  function cancel() {
    opening?.abort();
    lookup?.abort();
    opening = lookup = model = credentials = null;
    content.replaceChildren();
  }

  function stop() {
    cancel();
    if (dialog.open) dialog.close();
  }

  function showCommand(id, value) {
    const resource = model.resources[id].find((entry) => entry.id === value);
    if (!resource) return;
    if (id === 's3') {
      output(id).innerHTML = copyField(
        t('guide.aws_cli', 'AWS CLI command'),
        s3ConnectCommand(model.catalog.endpoint, resource.id),
      );
    } else if (id === 'nfs') {
      output(id).innerHTML = copyField(
        t('guide.nfs_mount', 'Linux mount command'),
        nfsMountCommand(resource),
      );
    } else {
      const address = webdavAddress(resource, model.files.webdav_endpoint);
      output(id).innerHTML =
        copyField(t('guide.dav_url', 'WebDAV URL'), address) +
        copyField(t('guide.dav_cmd', 'WebDAV command'), webdavConnectCommand(address)) +
        `<p><a href="${e(filePath(resource.id))}">${e(t('guide.dav_creds_link', 'Create credentials on the share page'))}</a>. ${e(t('guide.dav_creds_hint', 'Enter the short-lived password when curl prompts.'))}</p>`;
    }
  }

  async function showRegistry(repository, reference) {
    lookup?.abort();
    const request = new AbortController();
    lookup = request;
    const target = output('registry');
    target.textContent = '';
    if (!repository) return;
    target.textContent = t('guide.checking_repo', 'Checking repository permissions…');
    try {
      const page = await api.getRegistry(
        { repository },
        { csrf: credentials, signal: request.signal },
      );
      if (request.signal.aborted) return;
      const tag = reference || page.items?.[0]?.reference;
      const commands = registryConnectCommands(page, repository, tag);
      target.innerHTML = commands.length
        ? commands
            .map(({ title, value }) =>
              copyField(`Docker ${title.toLowerCase()} command`, value),
            )
            .join('')
        : `<p>${e(t('guide.no_repo_access', 'No push or pull access to this repository.'))}</p>`;
    } catch (error) {
      if (!request.signal.aborted) {
        target.textContent = [401, 403, 404].includes(error.status)
          ? t('guide.no_repo_access', 'No push or pull access to this repository.')
          : t('guide.repo_error', 'Could not check this repository. Try again.');
      }
    }
  }

  async function open(session, route) {
    if (dialog.open) return;
    cancel();
    const request = new AbortController();
    opening = request;
    credentials = session.csrf_token;
    const titleEl = document.getElementById('user-guide-title');
    if (titleEl) titleEl.textContent = t('nav.user_guide', 'User guide');
    status.textContent = t('guide.checking', 'Checking connection access…');
    dialog.showModal();
    const options = { signal: request.signal };
    const results = await Promise.allSettled([
      api.getCatalog(undefined, options),
      api.getShares(options),
      api.getRegistry(undefined, { ...options, csrf: credentials }),
    ]);
    if (request.signal.aborted) return;
    if (results.some((result) => result.reason?.status === 401)) {
      status.textContent = t(
        'guide.expired',
        'Your session has expired. Sign in again to see connections.',
      );
      return;
    }
    const [catalog, files, registry] = results.map((result) => result.value);
    const resources = guideResources(catalog, files, registry);
    model = { resources, catalog, files };
    const incomplete = results.some(
      (result) => result.status === 'rejected' && ![403, 404].includes(result.reason?.status),
    );
    const repo = route.repository || registry?.items?.[0] || '';
    content.innerHTML = [
      resources.s3.length
        ? section(
            's3',
            'S3',
            'bucket',
            '#/buckets',
            select('s3', t('guide.bucket', 'Bucket'), resources.s3, route.bucket),
            t('guide.s3_note', 'Use AWS CLI with your S3 credentials.'),
          )
        : '',
      resources.nfs.length
        ? section(
            'nfs',
            'NFS',
            'folder',
            '#/files',
            select('nfs', t('guide.share', 'File share'), resources.nfs, route.share),
            t('guide.nfs_note', 'Mount from an allowed host with the appropriate POSIX identity.'),
          )
        : '',
      resources.webdav.length
        ? section(
            'webdav',
            'WebDAV',
            'folder',
            '#/files',
            select('webdav', t('guide.dav_share', 'WebDAV share'), resources.webdav, route.share),
            t(
              'guide.dav_note',
              'Use the share URL in a WebDAV client or check the connection with curl.',
            ),
          )
        : '',
      resources.registry
        ? section(
            'registry',
            t('user.registry', 'Registry'),
            'package',
            registryPath(),
            `<form data-guide-repository><label for="guide-repository">${e(t('guide.repository', 'Repository'))}</label><div class="guide-lookup"><input id="guide-repository" name="repository" list="guide-repositories" maxlength="255" required value="${e(repo)}"><button class="button secondary">${e(t('guide.check_access', 'Check access'))}</button></div><datalist id="guide-repositories">${(registry.items || []).map((name) => `<option value="${e(name)}"></option>`).join('')}</datalist></form>`,
            t('guide.reg_note', 'Use an OIDC ID token for Docker sign-in.'),
          )
        : '',
    ].join('');
    status.textContent = incomplete
      ? t('guide.incomplete', 'Some connections could not be checked. Reopen the guide to retry.')
      : content.childElementCount
        ? ''
        : t('guide.none', 'No connections are available to your account.');
    content
      .querySelectorAll('[data-guide-select]')
      .forEach((field) => showCommand(field.dataset.guideSelect, field.value));
    enhanceSelects(content);
    if (resources.registry && repo)
      await showRegistry(repo, route.repository === repo ? route.reference : null);
  }

  dialog.addEventListener('close', () => {
    if (!dialog.open) cancel();
  });
  dialog.addEventListener('change', (event) => {
    const id = event.target.dataset.guideSelect;
    if (id) showCommand(id, event.target.value);
  });
  dialog.addEventListener('input', (event) => {
    if (event.target.id !== 'guide-repository') return;
    lookup?.abort();
    output('registry').textContent = '';
  });
  dialog.addEventListener('submit', (event) => {
    if (!event.target.matches('[data-guide-repository]')) return;
    event.preventDefault();
    showRegistry(new FormData(event.target).get('repository').trim());
  });
  dialog.addEventListener('click', async (event) => {
    if (event.target.closest('.guide-connection a')) {
      stop();
      return;
    }
    const button = event.target.closest('[data-guide-copy]');
    if (!button) return;
    const text = button.closest('.guide-copy').querySelector('pre').textContent;
    try {
      await navigator.clipboard.writeText(text);
      status.textContent = t('guide.copied', 'Copied to clipboard.');
    } catch {
      status.textContent = t(
        'guide.copy_failed',
        'Clipboard unavailable. Select the text to copy it.',
      );
    }
  });
  return { open, stop };
}
