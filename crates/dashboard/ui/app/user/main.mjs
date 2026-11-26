import { command as uploadCommand } from './uploads/api.mjs';
import { pendingUploads } from './uploads/views.mjs';
import { createContainers } from './containers/main.mjs';
import { createRegistry } from './registry/main.mjs';
import { shares, directory, fileBreadcrumbs } from './files/views.mjs';
import { createFileActions } from './files/actions.mjs';
import { createGuide } from './guide.mjs';
import { pageWindow, restorePageFocus } from '../controls/pagination.mjs';
import { enhanceSelects } from '../controls/select.mjs';
import * as api from '../api.mjs';
import { escapeHtml as e } from '../format.mjs';
import { applyStaticI18n, t } from '../i18n.mjs';
import { buckets, objects, breadcrumbs, account, syncProfileRail } from './views.mjs';
import { bucketPath, filePath, catalogRoute } from './navigation.mjs';
import { stateView } from '../views/states.mjs';

const $ = (id) => document.getElementById(id);

export function createPortal({ onSession, onExpired, onLogout }) {
  const guide = createGuide();
  const state = {
    active: false,
    session: null,
    buckets: [],
    shares: [],
    sharesLoaded: false,
    containers: { containers: [], can_create: false },
    sharePage: 1,
    maxUpload: 0,
    davEndpoint: null,
    s3Endpoint: null,
    resumable: false,
    uploads: null,
    uploadAfter: null,
    catalogLoaded: false,
    bucketPage: 1,
    objectPage: 1,
    accountRulePage: 1,
    accountUsagePage: 1,
    usage: null,
    query: '',
    route: { kind: 'buckets' },
    after: null,
    previous: [],
    page: null,
    epoch: 0,
    timer: null,
    loading: false,
    controller: null,
    denied: false,
  };
  const containers = createContainers({
    context: () =>
      ['buckets', 'shares'].includes(state.route.kind) && state.active
        ? {
            kind: state.route.kind === 'buckets' ? 'bucket' : 'share',
            can_create: state.containers.can_create,
            records: state.containers.containers,
            csrf: state.session.csrf_token,
          }
        : null,
    onComplete: async () => {
      invalidate();
      await refresh();
    },
  });
  const registry = createRegistry({ onSession, onExpired });
  const fileActions = createFileActions({
    context: () => {
      if (!state.active || !['directory', 'objects'].includes(state.route.kind) || !state.page)
        return null;
      return {
        kind: state.route.kind === 'objects' ? 'objects' : 'files',
        share: state.route.kind === 'objects' ? state.route.bucket : state.route.share,
        path: state.route.kind === 'objects' ? state.route.prefix : state.route.path,
        csrf: state.session.csrf_token,
        can_upload: state.page.can_upload === true,
        can_mkdir: state.page.can_mkdir === true,
        max_upload_bytes: state.page.max_upload_bytes || state.maxUpload,
        resumable: state.page.resumable === true || state.resumable,
        uploads: state.uploads,
      };
    },
    onComplete: async () => {
      if (!state.active) return;
      invalidate();
      state.page = null;
      await refresh();
    },
  });

  function closeUserMenu() {
    document?.body?.classList?.remove('user-sidebar-open');
    $('user-mobile-menu')?.setAttribute('aria-expanded', 'false');
    if ($('user-sidebar-overlay')) $('user-sidebar-overlay').hidden = true;
  }

  function syncRail(session) {
    syncProfileRail(session, { prefix: 'user', admin: false });
    const vr = session?.viewer_range;
    const bCount = vr ? vr.spaces?.buckets?.count : state.catalogLoaded ? state.buckets.length : null;
    const fCount = vr ? vr.spaces?.files?.count : state.sharesLoaded ? state.shares.length : null;
    if ($('user-buckets-badge'))
      $('user-buckets-badge').textContent =
        bCount === null || bCount === undefined ? '—' : String(bCount);
    if ($('user-files-badge'))
      $('user-files-badge').textContent =
        fCount === null || fCount === undefined ? '—' : String(fCount);
    if ($('user-registry-badge')) {
      const reg = vr?.spaces?.registry;
      $('user-registry-badge').textContent = !reg
        ? '—'
        : !reg.configured
          ? 'Off'
          : !reg.accessible
            ? '0'
            : reg.can_push
              ? 'RW'
              : 'RO';
    }
    if (vr) {
      $('user-buckets-nav')?.setAttribute?.(
        'data-tooltip',
        vr.spaces?.buckets?.accessible
          ? `${vr.spaces.buckets.count} permitted buckets (${vr.spaces.buckets.can_write ? 'read/write' : 'read-only'}).`
          : 'No bucket access in your current viewer range.',
      );
      $('user-files-nav')?.setAttribute?.(
        'data-tooltip',
        vr.spaces?.files?.accessible
          ? `${vr.spaces.files.count} permitted shares (${vr.spaces.files.can_write ? 'read/write' : 'read-only'}).`
          : 'No file shares in your current viewer range.',
      );
      $('user-registry-nav')?.setAttribute?.(
        'data-tooltip',
        !vr.spaces?.registry?.configured
          ? 'Registry not enabled on this deployment.'
          : vr.spaces.registry.accessible
            ? `Container registry access (${vr.spaces.registry.can_push ? 'pull & push' : 'pull only'}).`
            : 'No registry permissions in your current viewer range.',
      );
    }
    $('user-buckets-nav')?.classList?.toggle('is-restricted', !!vr && !vr.spaces?.buckets?.accessible);
    $('user-files-nav')?.classList?.toggle('is-restricted', !!vr && !vr.spaces?.files?.accessible);
    $('user-registry-nav')?.classList?.toggle(
      'is-restricted',
      !!vr && !vr.spaces?.registry?.accessible,
    );
    if ($('user-quick-tree') && $('user-quick-links')) {
      const pinned = [
        ...(vr?.spaces?.buckets?.targets || state.buckets.map((name) => ({ name })))
          .slice(0, 3)
          .map((item) => ({
            label: item.name,
            kind: 'S3',
            href: bucketPath(item.name),
          })),
        ...(vr?.spaces?.files?.targets || state.shares).slice(0, 3).map((s) => ({
          label: s.name || s.id,
          kind: 'NFS',
          href: filePath(s.id),
        })),
      ];
      $('user-quick-tree').hidden = !pinned.length;
      $('user-quick-links').innerHTML = pinned
        .map(
          (p) =>
            `<a href="${e(p.href)}"><span>${e(p.label)}</span><span class="user-quick-kind">${e(p.kind)}</span></a>`,
        )
        .join('');
    }
  }

  function setSession(session) {
    if (
      state.session &&
      (state.session.principal !== session.principal ||
        state.session.csrf_token !== session.csrf_token ||
        state.session.role !== session.role ||
        state.session.permissions_revision !== session.permissions_revision)
    ) {
      guide.stop();
      state.after = null;
      state.objectPage = 1;
      state.accountRulePage = 1;
      state.accountUsagePage = 1;
      state.usage = null;
      state.previous = [];
      state.page = null;
      state.buckets = [];
      state.shares = [];
      state.sharesLoaded = false;
      state.davEndpoint = null;
      state.catalogLoaded = false;
    }
    state.session = session;
    $('user-admin').hidden = session.is_admin !== true;
    const spaceSel = $('user-admin')?.querySelector?.('[data-space-select]');
    if (spaceSel) spaceSel.value = 'user';
    syncRail(session);
  }

  function stop(clear = false) {
    state.active = false;
    guide.stop();
    fileActions.stop(clear);
    containers.stop();
    registry.stop(clear);
    closeUserMenu();
    invalidate();
    if (clear) {
      state.session = null;
      state.route = { kind: 'buckets' };
      state.buckets = [];
      state.shares = [];
      state.sharesLoaded = false;
      state.catalogLoaded = false;
      state.query = '';
      state.bucketPage = 1;
      state.sharePage = 1;
      state.after = null;
      state.objectPage = 1;
      state.accountRulePage = 1;
      state.accountUsagePage = 1;
      state.usage = null;
      state.previous = [];
      state.page = null;
      state.denied = false;
      $('user-content').replaceChildren();
      $('user-prefix').value = '';
      $('user-breadcrumb').replaceChildren();
      $('user-updated').textContent = '';
      $('user-error').hidden = true;
      syncProfileRail(null, { prefix: 'user', admin: false });
      $('user-admin').hidden = true;
      if ($('user-quick-tree')) $('user-quick-tree').hidden = true;
    }
  }

  function render() {
    applyStaticI18n();
    $('user-new-container').hidden =
      !['buckets', 'shares'].includes(state.route.kind) || !state.containers.can_create;
    $('user-new-container').textContent =
      state.route.kind === 'shares' ? t('user.new_share') : t('user.new_bucket');
    $('user-new-repository').hidden = true;
    $('user-registry-nav').setAttribute('aria-current', 'false');
    $('user-search-submit').textContent =
      state.route.kind === 'directory' ? t('user.open_path') : t('user.search');
    if ($('user-new-folder')) $('user-new-folder').textContent = t('user.new_folder');
    if ($('user-upload')) $('user-upload').textContent = t('user.upload');
    if ($('user-refresh')) $('user-refresh').textContent = t('nav.refresh');
    const focused = document.activeElement;
    const paging = focused?.closest?.('[data-page-scope]');
    const link = focused?.closest?.('.listing-link')?.getAttribute('href');
    state.bucketPage = pageWindow(
      state.buckets.filter((name) =>
        name.toLocaleLowerCase('en').includes(state.query.toLocaleLowerCase('en')),
      ).length,
      state.bucketPage,
    ).page;
    const { kind, bucket, prefix } = state.route;
    const share = state.shares.find((s) => s.id === state.route.share) || {
      id: state.route.share,
      name: state.route.share,
    };
    const files = kind === 'directory';
    state.sharePage = pageWindow(
      state.shares.filter((s) =>
        `${s.name} ${s.host}`.toLowerCase().includes(state.query.toLowerCase()),
      ).length,
      state.sharePage,
    ).page;
    const title =
      kind === 'shares'
        ? t('user.shares')
        : files
          ? share.name
          : kind === 'account'
            ? t('user.account')
            : kind === 'objects'
              ? bucket
              : kind === 'missing'
                ? t('nav.not_found', 'Page not found')
                : t('user.buckets');
    syncRail(state.session);
    $('user-title').textContent = title;
    if ($('user-subtitle')) {
      $('user-subtitle').textContent = '';
      $('user-subtitle').hidden = true;
    }
    document.title = `${title} · Gamja`;
    $('user-breadcrumb').hidden = kind !== 'objects' && !files;
    $('user-breadcrumb').innerHTML = files
      ? fileBreadcrumbs(share, state.route.path)
      : kind === 'objects'
        ? breadcrumbs(bucket, prefix)
        : '';
    $('user-new-folder').hidden = (!files && kind !== 'objects') || state.page?.can_mkdir !== true;
    $('user-upload').hidden = (!files && kind !== 'objects') || state.page?.can_upload !== true;
    $('user-tools').hidden = !['buckets', 'objects', 'shares', 'directory'].includes(kind);
    $('user-prefix').placeholder =
      kind === 'shares'
        ? t('user.find_share', 'Find share by name')
        : files
          ? t('user.dir_path', 'Directory path')
          : kind === 'buckets'
            ? t('user.find_bucket', 'Find bucket by name')
            : t('user.key_prefix', 'Filter by key prefix');
    $('user-prefix').setAttribute(
      'aria-label',
      kind === 'shares'
        ? t('user.find_share', 'Find share by name')
        : files
          ? t('user.dir_path', 'Directory path')
          : kind === 'buckets'
            ? t('user.find_bucket', 'Find bucket by name')
            : t('user.key_prefix', 'Key prefix'),
    );
    $('user-paging').hidden = (!files && kind !== 'objects') || !state.page || state.denied;
    $('user-paging').setAttribute('aria-label', files ? 'Files pagination' : 'Objects pagination');
    $('user-files-nav').setAttribute(
      'aria-current',
      ['shares', 'directory'].includes(kind) ? 'page' : 'false',
    );
    $('user-first').disabled = state.objectPage === 1;
    $('user-page-number').textContent = `Page ${state.objectPage}`;
    $('user-buckets-nav').setAttribute(
      'aria-current',
      ['buckets', 'objects'].includes(kind) ? 'page' : 'false',
    );
    $('user-identity').setAttribute('aria-current', kind === 'account' ? 'page' : 'false');

    const uploadsHtml =
      files || kind === 'objects'
        ? pendingUploads(
            state.uploads ? { ...state.uploads, has_previous: !!state.uploadAfter } : null,
          )
        : '';

    if (kind === 'account')
      $('user-content').innerHTML = account(state.session, {
        rulePage: state.accountRulePage,
        usage: state.usage,
        usagePage: state.accountUsagePage,
      });
    else if (kind === 'missing')
      $('user-content').innerHTML = stateView('not-found', { full: true })
        .replace('/console/#/overview', '#/buckets')
        .replace(t('state.back_overview', 'Back to overview'), t('state.back_buckets', 'Back to buckets'));
    else if (state.denied) $('user-content').innerHTML = stateView('denied');
    else if (kind === 'shares')
      $('user-content').innerHTML = state.sharesLoaded
        ? shares(
            state.shares,
            state.query,
            state.sharePage,
            state.containers.containers,
            state.session?.viewer_range,
            state.usage,
          )
        : stateView('connecting', { loadingText: t('user.loading_shares', 'Loading file shares.') });
    else if (files && state.page)
      $('user-content').innerHTML = directory(state.page, share, state.route.path, {
        inspector: true,
        davEndpoint: state.davEndpoint,
        range: state.session?.viewer_range,
        usage: state.usage,
        uploadsHtml,
      });
    else if (files)
      $('user-content').innerHTML = stateView('connecting', {
        loadingText: t('user.loading_dir', 'Loading directory.'),
      });
    else if (kind === 'buckets' && !state.catalogLoaded)
      $('user-content').innerHTML = stateView('connecting', {
        loadingText: t('user.loading_buckets', 'Loading buckets.'),
      });
    else if (kind === 'buckets')
      $('user-content').innerHTML = buckets(
        state.buckets,
        state.query,
        state.bucketPage,
        state.containers.containers,
        state.session?.viewer_range,
        state.usage,
      );
    else if (state.page)
      $('user-content').innerHTML = objects(state.page, prefix, bucket, {
        inspector: true,
        endpoint: state.s3Endpoint,
        range: state.session?.viewer_range,
        usage: state.usage,
        uploadsHtml,
      });
    else
      $('user-content').innerHTML = stateView('connecting', {
        loadingText: t('user.loading_objects', 'Loading objects.'),
      });

    enhanceSelects($('user-content'));
    $('user-previous').disabled = !state.previous.length;
    $('user-next').disabled = !state.page?.next_cursor;
    if (paging)
      restorePageFocus($('user-content'), paging.dataset.pageScope, paging.dataset.pageAction);
    else if (link)
      [...$('user-content').querySelectorAll('.listing-link')]
        .find((a) => a.getAttribute('href') === link)
        ?.focus({ preventScroll: true });
  }

  async function refresh() {
    if (state.active && state.route.kind === 'registry') return registry.refresh();
    if (!state.active || state.loading || document.hidden) return;
    state.loading = true;
    const controller = new AbortController();
    state.controller = controller;
    const epoch = state.epoch;
    clearTimeout(state.timer);
    $('user-refresh').disabled = true;
    $('user-error').hidden = true;
    if (!state.page && ['objects', 'directory'].includes(state.route.kind)) render();
    let authenticated = false,
      retry = false;
    try {
      const session = await api.getSession({ signal: controller.signal });
      if (!state.active || epoch !== state.epoch) return;
      authenticated = true;
      setSession(session);
      onSession(session);
      if (['buckets', 'objects'].includes(state.route.kind)) {
        const response = await api.getCatalog(undefined, { signal: controller.signal });
        if (!state.active || epoch !== state.epoch) return;
        state.buckets = response.buckets;
        state.s3Endpoint = response.endpoint;
        state.catalogLoaded = true;
        state.denied = false;
        if (state.route.kind === 'objects') {
          if (!state.buckets.includes(state.route.bucket)) {
            state.page = null;
            state.denied = true;
          } else {
            const page = await api.getCatalog(
              {
                bucket: state.route.bucket,
                prefix: state.route.prefix,
                after: state.after,
                folders: true,
                limit: 20,
              },
              { signal: controller.signal, csrf: state.session.csrf_token },
            );
            if (!state.active || epoch !== state.epoch) return;
            state.page = page;
          }
        }
      }
      if (['shares', 'directory'].includes(state.route.kind)) {
        const result = await api.getShares({ signal: controller.signal });
        if (!state.active || epoch !== state.epoch) return;
        state.shares = result.shares;
        state.sharesLoaded = true;
        state.maxUpload = result.max_upload_bytes;
        state.davEndpoint = result.webdav_endpoint || null;
        state.resumable = result.resumable === true;
        state.denied = false;
        if (state.route.kind === 'directory') {
          if (!state.shares.some((s) => s.id === state.route.share)) {
            state.denied = true;
            state.page = null;
          } else {
            const page = await api.listFiles(
              { share: state.route.share, path: state.route.path, after: state.after },
              { csrf: state.session.csrf_token, signal: controller.signal },
            );
            if (!state.active || epoch !== state.epoch) return;
            state.page = page;
          }
        }
      }
      if (['buckets', 'shares'].includes(state.route.kind)) {
        try {
          const result = await api.containerCommand(
            {
              operation: 'list',
              kind: state.route.kind === 'buckets' ? 'bucket' : 'share',
              name: '',
            },
            state.session.csrf_token,
            { signal: controller.signal },
          );
          if (!state.active || epoch !== state.epoch) return;
          state.containers = result;
        } catch (error) {
          if (error.status !== 404) throw error;
          state.containers = { containers: [], can_create: false };
        }
      }
      if (
        ['objects', 'directory'].includes(state.route.kind) &&
        (state.page?.resumable || state.resumable)
      ) {
        const r = state.route;
        const context = {
          kind: r.kind === 'objects' ? 'objects' : 'files',
          share: r.bucket || r.share,
          path: r.kind === 'objects' ? r.prefix : r.path ? `${r.path}/` : '',
          csrf: state.session.csrf_token,
        };
        const page = await uploadCommand(
          context,
          'list',
          { after: state.uploadAfter },
          { signal: controller.signal },
        );
        if (!state.active || epoch !== state.epoch) return;
        state.uploads = page;
      } else state.uploads = null;
      if (['buckets', 'objects', 'shares', 'directory', 'account'].includes(state.route.kind)) {
        try {
          const usage = await api.getUserUsage({ signal: controller.signal });
          if (!state.active || epoch !== state.epoch) return;
          state.usage = usage;
        } catch {
          if (!state.active || epoch !== state.epoch) return;
          state.usage = null;
        }
      }
      syncRail(state.session);
      render();
      $('user-updated').textContent = `Updated at ${new Date().toISOString().slice(11, 19)} UTC`;
    } catch (error) {
      if (!state.active || epoch !== state.epoch) return;
      if (state.uploadAfter && (error.status === 400 || error.status === 409)) {
        state.uploadAfter = null;
        retry = true;
        return;
      }
      if (
        state.route.kind === 'directory' &&
        state.after &&
        (error.status === 400 || error.status === 409)
      ) {
        state.after = null;
        state.previous = [];
        state.objectPage = 1;
        state.page = null;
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
      } else if (
        (!state.page && ['objects', 'directory'].includes(state.route.kind)) ||
        (!state.catalogLoaded && !state.sharesLoaded)
      )
        $('user-content').innerHTML = stateView('offline');
      else {
        $('user-error').textContent = 'Connection unavailable. Showing the last listing.';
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

  async function show(section, session) {
    stop();
    const route = catalogRoute(section);
    if (
      route.share !== state.route.share ||
      route.path !== state.route.path ||
      route.bucket !== state.route.bucket ||
      route.prefix !== state.route.prefix ||
      route.kind !== state.route.kind
    ) {
      state.after = null;
      state.objectPage = 1;
      state.previous = [];
      state.page = null;
      state.denied = false;
    }
    if (route.kind !== state.route.kind && ['buckets', 'shares'].includes(route.kind))
      state.query = '';
    state.active = true;
    state.route = route;
    setSession(session);
    if (route.kind === 'registry') {
      await registry.show(route, session);
      return;
    }
    $('user-prefix').value = ['buckets', 'shares'].includes(route.kind)
      ? state.query
      : route.kind === 'directory'
        ? route.path
        : route.prefix || '';
    render();
    await refresh();
  }

  function invalidate() {
    state.uploads = null;
    state.uploadAfter = null;
    state.controller?.abort();
    state.epoch++;
    state.loading = false;
    clearTimeout(state.timer);
  }

  $('user-mobile-menu')?.addEventListener('click', () => {
    const open = document?.body?.classList?.toggle('user-sidebar-open');
    $('user-mobile-menu')?.setAttribute('aria-expanded', String(!!open));
    if ($('user-sidebar-overlay')) $('user-sidebar-overlay').hidden = !open;
  });
  $('user-sidebar-overlay')?.addEventListener('click', closeUserMenu);
  $('user-refresh').addEventListener('click', refresh);
  $('user-signout').addEventListener('click', onLogout);
  $('user-guide-open').addEventListener('click', () => {
    if (state.active && state.session) guide.open(state.session, state.route);
  });
  document.addEventListener('visibilitychange', () => {
    if (state.active && !document.hidden) refresh();
  });
  $('user-search').addEventListener('submit', (event) => {
    event.preventDefault();
    if (state.route.kind === 'registry') {
      registry.search($('user-prefix').value);
      return;
    }
    if (['buckets', 'shares'].includes(state.route.kind)) {
      filterContainers();
    } else if (state.route.kind === 'directory') {
      location.hash = filePath(state.route.share, $('user-prefix').value);
    } else if (state.route.kind === 'objects') {
      const next = bucketPath(state.route.bucket, $('user-prefix').value);
      if (location.hash === next) refresh();
      else location.hash = next;
    }
  });
  function filterContainers() {
    if (!['buckets', 'shares'].includes(state.route.kind)) return;
    state.query = $('user-prefix').value;
    state.bucketPage = 1;
    state.sharePage = 1;
    render();
  }
  $('user-prefix').addEventListener('input', filterContainers);
  $('user-content').addEventListener('click', (event) => {
    if (event.target.closest('[data-upload-page]') || event.target.closest('[data-upload-first]')) {
      const after = event.target.closest('[data-upload-page]') ? state.uploads?.next_cursor : null;
      invalidate();
      state.uploadAfter = after;
      refresh();
      return;
    }

    const paging = event.target.closest('[data-page-scope]');
    if (!paging || paging.disabled) return;
    const page = Number(paging.dataset.page);
    if (Number.isSafeInteger(page) && page > 0) {
      if (paging.dataset.pageScope === 'File shares') state.sharePage = page;
      else if (paging.dataset.pageScope === 'Buckets') state.bucketPage = page;
      else if (paging.dataset.pageScope === 'AccountRules') state.accountRulePage = page;
      else if (paging.dataset.pageScope === 'AccountUsage') state.accountUsagePage = page;
      else return;
      render();
    }
  });
  $('user-first').addEventListener('click', () => {
    if (state.route.kind === 'registry') {
      registry.first();
      return;
    }
    invalidate();
    state.after = null;
    state.previous = [];
    state.objectPage = 1;
    state.page = null;
    refresh();
  });
  $('user-next').addEventListener('click', () => {
    if (state.route.kind === 'registry') {
      registry.next();
      return;
    }
    if (!state.page?.next_cursor) return;
    invalidate();
    state.previous.push(state.after);
    if (state.previous.length > 32) state.previous.shift();
    state.after = state.page.next_cursor;
    state.objectPage++;
    state.page = null;
    refresh();
  });
  $('user-previous').addEventListener('click', () => {
    if (state.route.kind === 'registry') {
      registry.previous();
      return;
    }
    if (!state.previous.length) return;
    invalidate();
    state.after = state.previous.pop();
    state.objectPage--;
    state.page = null;
    refresh();
  });
  function quickDestinations() {
    return [
      ...state.buckets.map((name) => ({ label: name, group: 'Bucket', href: bucketPath(name) })),
      ...state.shares.map(({ name, id }) => ({
        label: name,
        group: 'File share',
        href: filePath(id),
      })),
    ];
  }
  function currentLink() {
    if (!state.active || state.denied) return null;
    const { kind, bucket, prefix, share, path } = state.route;
    if (state.page && kind === 'objects') return bucketPath(bucket, prefix);
    if (state.page && kind === 'directory') return filePath(share, path);
    return ['buckets', 'shares', 'account'].includes(kind)
      ? `#/${kind === 'shares' ? 'files' : kind}`
      : null;
  }
  return { show, stop, refresh, setSession, quickDestinations, currentLink };
}
