import * as api from '../../api.mjs';
import { escapeHtml as e } from '../../format.mjs';
import { applyStaticI18n, t } from '../../i18n.mjs';
import { stateView } from '../../views/states.mjs';
import { registryPath } from '../navigation.mjs';
import { repositories, images, detail, commands } from './views.mjs';
import { restorePageFocus } from '../../controls/pagination.mjs';

const $ = (id) => document.getElementById(id);

export function createRegistry({ onSession, onExpired }) {
  const state = {
    active: false,
    route: null,
    session: null,
    page: null,
    after: null,
    previous: [],
    number: 1,
    epoch: 0,
    loading: false,
    controller: null,
    timer: null,
    layerPage: 1,
    platformPage: 1,
    usage: null,
    denied: false,
    missing: false,
  };
  let command = null,
    operationController = null;

  function stop(clear = false) {
    state.active = false;
    state.epoch++;
    state.controller?.abort();
    operationController?.abort();
    state.loading = false;
    if (clear) {
      state.page = null;
      state.session = null;
      state.after = null;
      state.previous = [];
      state.route = null;
      state.usage = null;
      command = null;
      $('registry-dialog-description').textContent = '';
      $('registry-name').value = '';
      $('registry-error').textContent = '';
    }
    clearTimeout(state.timer);
    if ($('registry-dialog').open) $('registry-dialog').close();
  }

  function reset() {
    state.after = null;
    state.previous = [];
    state.number = 1;
    state.page = null;
    state.denied = false;
    state.missing = false;
  }

  function render() {
    applyStaticI18n();
    const r = state.route,
      p = state.page;
    const title = r.repository || t('user.registry');
    $('user-title').textContent = title;
    if ($('user-subtitle')) {
      $('user-subtitle').textContent = '';
      $('user-subtitle').hidden = true;
    }
    document.title = `${title} · Gamja`;
    $('user-buckets-nav').setAttribute('aria-current', 'false');
    $('user-files-nav').setAttribute('aria-current', 'false');
    $('user-registry-nav').setAttribute('aria-current', 'page');
    $('user-identity').setAttribute('aria-current', 'false');
    $('user-new-container').hidden = true;
    $('user-new-folder').hidden = true;
    $('user-upload').hidden = true;
    $('user-new-repository').hidden = !!r.repository || !p?.can_create;
    $('user-new-repository').textContent = t('user.new_repo');
    if ($('user-refresh')) $('user-refresh').textContent = t('nav.refresh');
    $('user-tools').hidden = false;
    $('user-prefix').placeholder = r.repository
      ? t('registry.search_ref', 'Tag or digest')
      : p?.can_catalog === false
        ? t('registry.search_repo_name', 'Repository name')
        : t('registry.search_repo_prefix', 'Repository prefix');
    $('user-prefix').setAttribute('aria-label', $('user-prefix').placeholder);
    $('user-search-submit').textContent =
      r.repository || p?.can_catalog === false
        ? t('user.open', 'Open')
        : t('user.search', 'Search');
    $('user-breadcrumb').hidden = !r.repository;
    $('user-breadcrumb').innerHTML = r.repository
      ? `<a href="#/registry">${e(t('user.registry'))}</a><span aria-hidden="true">/</span>${r.reference ? `<a href="${e(registryPath(r.repository))}">${e(r.repository)}</a><span aria-hidden="true">/</span><span aria-current="page">${e(r.reference)}</span>` : `<span aria-current="page">${e(r.repository)}</span>`}`
      : '';
    $('user-paging').hidden = !!r.reference || !p || state.denied || state.missing;
    $('user-paging').setAttribute('aria-label', 'Registry pagination');
    $('user-first').disabled = state.number === 1;
    $('user-previous').disabled = !state.previous.length;
    $('user-next').disabled = !p?.next_cursor;
    $('user-page-number').textContent = `Page ${state.number}`;
    const focused = document.activeElement;
    const paging = focused?.closest?.('[data-page-scope]');
    if (state.denied) $('user-content').innerHTML = stateView('denied');
    else if (state.missing)
      $('user-content').innerHTML = stateView('not-found')
        .replace('/console/#/overview', '#/registry')
        .replace(t('state.back_overview', 'Back to overview'), t('registry.back', 'Back to registry'));
    else if (!p)
      $('user-content').innerHTML = stateView('connecting', {
        loadingText: t('registry.loading', 'Loading registry.'),
      });
    else if (!p.configured || !r.repository)
      $('user-content').innerHTML = repositories(p, state.usage);
    else
      $('user-content').innerHTML =
        (r.reference ? detail(p, state) : images(p, r.repository, r.manifests)) +
        commands(p, r.repository, r.reference);
    if (paging)
      restorePageFocus($('user-content'), paging.dataset.pageScope, paging.dataset.pageAction);
  }

  async function refresh() {
    if (!state.active || state.loading || document.hidden) return;
    state.loading = true;
    clearTimeout(state.timer);
    const epoch = state.epoch;
    const controller = new AbortController();
    state.controller = controller;
    let authenticated = false,
      retry = false;
    $('user-refresh').disabled = true;
    $('user-error').hidden = true;
    try {
      const session = await api.getSession({ signal: controller.signal });
      if (!state.active || epoch !== state.epoch) return;
      if (
        state.session &&
        (session.csrf_token !== state.session.csrf_token ||
          session.permissions_revision !== state.session.permissions_revision ||
          session.role !== state.session.role)
      ) {
        reset();
        state.usage = null;
        render();
      }
      authenticated = true;
      state.session = session;
      onSession(session);
      const page = await api.getRegistry(
        { ...state.route, after: state.after },
        { signal: controller.signal, csrf: session.csrf_token },
      );
      if (!state.active || epoch !== state.epoch) return;
      state.page = page;
      state.denied = false;
      state.missing = false;
      try {
        const usage = await api.getUserUsage({ signal: controller.signal });
        if (!state.active || epoch !== state.epoch) return;
        state.usage = usage;
      } catch {
        if (!state.active || epoch !== state.epoch) return;
        state.usage = null;
      }
      render();
      $('user-updated').textContent = `Updated at ${new Date().toISOString().slice(11, 19)} UTC`;
    } catch (error) {
      if (!state.active || epoch !== state.epoch) return;
      if (error.status === 400 && state.after) {
        reset();
        retry = true;
      } else if (error.status === 401 || error.status === 403) {
        if (!authenticated) {
          stop();
          await onExpired();
          return;
        }
        state.page = null;
        state.denied = true;
        render();
      } else if (error.status === 404 || error.status === 400) {
        state.page = null;
        state.missing = true;
        render();
      } else if (!state.page) $('user-content').innerHTML = stateView('offline');
      else {
        $('user-error').textContent =
          error.status === 429
            ? 'Registry busy. Try again.'
            : 'Connection unavailable. Showing the last listing.';
        $('user-error').hidden = false;
      }
    } finally {
      if (epoch === state.epoch) {
        state.loading = false;
        $('user-refresh').disabled = false;
        if (state.active) state.timer = setTimeout(refresh, retry ? 0 : 15000);
      }
    }
  }

  async function show(route, session) {
    stop();
    reset();
    state.route = route;
    state.session = session;
    state.active = true;
    state.layerPage = 1;
    state.platformPage = 1;
    $('user-prefix').value = route.reference || route.prefix || '';
    render();
    await refresh();
  }

  function stepPage(mutate) {
    mutate();
    state.controller?.abort();
    state.epoch++;
    state.loading = false;
    render();
    refresh();
  }

  function first() {
    stepPage(reset);
  }

  function next() {
    if (!state.page?.next_cursor) return;
    stepPage(() => {
      state.previous.push(state.after);
      if (state.previous.length > 32) state.previous.shift();
      state.after = state.page.next_cursor;
      state.number++;
      state.page = null;
    });
  }

  function previous() {
    if (!state.previous.length) return;
    stepPage(() => {
      state.after = state.previous.pop();
      state.number--;
      state.page = null;
    });
  }

  function search(value) {
    const r = state.route;
    if (r.repository) location.hash = registryPath(r.repository, value);
    else if (state.page?.can_catalog === false) location.hash = registryPath(value);
    else location.hash = registryPath('', null, false, value);
  }

  $('user-new-repository').addEventListener('click', () => {
    if (!state.active || !state.page?.can_create) return;
    command = { operation: 'create' };
    $('registry-dialog-title').textContent = t('user.new_repo', 'New repository');
    $('registry-name-row').hidden = false;
    $('registry-name').disabled = false;
    $('registry-name').value = '';
    $('registry-confirm-row').hidden = true;
    $('registry-error').hidden = true;
    $('registry-dialog-description').textContent = '';
    $('registry-submit').textContent = t('user.create', 'Create');
    $('registry-dialog').showModal();
    $('registry-name').focus();
  });

  $('user-content').addEventListener('click', async (event) => {
    if (!state.active) return;
    const mode = event.target.closest('[data-registry-mode]');
    if (mode) {
      location.hash = registryPath(
        state.route.repository,
        null,
        mode.dataset.registryMode === 'manifests',
      );
      return;
    }
    const paging = event.target.closest('[data-page-scope]');
    if (paging && !paging.disabled) {
      const field = { Layers: 'layerPage', Platforms: 'platformPage' }[paging.dataset.pageScope],
        page = Number(paging.dataset.page);
      if (field && Number.isSafeInteger(page) && page > 0) {
        state[field] = page;
        render();
      }
      return;
    }
    const copy = event.target.closest('[data-registry-copy]');
    if (copy) {
      try {
        await navigator.clipboard.writeText($(copy.dataset.registryCopy).textContent);
        copy.textContent = t('user.copied', 'Copied');
      } catch {
        copy.textContent = t('user.select_and_copy', 'Select and copy');
      }
      return;
    }
    const remove = event.target.closest('[data-registry-delete]');
    if (remove && state.page?.can_delete) {
      let item;
      try {
        item = JSON.parse(decodeURIComponent(remove.dataset.registryDelete));
      } catch {
        return;
      }
      command = { operation: 'delete', repository: state.route.repository, ...item };
      const isDigest = item.reference.startsWith('sha256:');
      $('registry-dialog-title').textContent = isDigest
        ? t('registry.delete_manifest', 'Delete manifest')
        : t('registry.delete_tag', 'Delete tag');
      $('registry-name-row').hidden = true;
      $('registry-name').disabled = true;
      $('registry-confirm-row').hidden = false;
      $('registry-confirm').checked = false;
      $('registry-error').hidden = true;
      $('registry-dialog-description').textContent = isDigest
        ? `${command.repository}@${item.reference} · Removes the manifest; tags pointing to it will stop resolving.`
        : `${command.repository}:${item.reference} · Removes this tag only.`;
      $('registry-submit').textContent = t('user.delete', 'Delete');
      $('registry-dialog').showModal();
    }
  });

  $('registry-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!state.active || !command) return;
    if (command.operation === 'delete' && !$('registry-confirm').checked) {
      $('registry-error').textContent = 'Confirm deletion.';
      $('registry-error').hidden = false;
      return;
    }
    const current = state.epoch;
    const request =
      command.operation === 'create'
        ? { ...command, repository: $('registry-name').value.trim() }
        : command;
    $('registry-submit').disabled = true;
    operationController = new AbortController();
    try {
      await api.registryCommand(request, state.session.csrf_token, {
        signal: operationController.signal,
      });
      if (!state.active || current !== state.epoch) return;
      $('registry-dialog').close();
      if (request.operation === 'create' || state.route.reference)
        location.hash = registryPath(request.repository, null, state.route.manifests);
      else await refresh();
    } catch (error) {
      if (current !== state.epoch) return;
      $('registry-error').textContent =
        error.status === 409
          ? 'The reference changed or the repository already exists. Refresh and retry.'
          : error.status === 401 || error.status === 403
            ? 'Access denied.'
            : 'Operation failed. Refresh before retrying.';
      $('registry-error').hidden = false;
    } finally {
      operationController = null;
      $('registry-submit').disabled = false;
    }
  });

  $('registry-close').addEventListener('click', () => {
    operationController?.abort();
    $('registry-dialog').close();
    if (state.active) refresh();
  });

  $('registry-dialog').addEventListener('cancel', () => {
    operationController?.abort();
    if (state.active) refresh();
  });

  return { show, stop, refresh, first, next, previous, search };
}
