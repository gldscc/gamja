import { installTooltips } from './controls/tooltip.mjs';
import { restorePageFocus } from './controls/pagination.mjs';
import * as api from './api.mjs';
import { age } from './format.mjs';
import { overview } from './views/overview.mjs';
import { buildAdminOp, cluster, previewSummary } from './views/cluster.mjs';
import { volumes, deviceDetails } from './views/volumes.mjs';
import { activity } from './views/activity.mjs';
import { access } from './views/access.mjs';
import { stateView } from './views/states.mjs';
import { notices } from './views/shared.mjs';
import { operationFields, operations } from './views/management.mjs';
import { createPortal } from './user/main.mjs';
import { navigation } from './user/navigation.mjs';
import { enhanceSelects } from './controls/select.mjs';
import { installQuickOpen } from './controls/quick-open.mjs';

const $ = (id) => document.getElementById(id);
const pages = {
  overview: {
    label: 'Overview',
    title: 'Overview',
    subtitle: '',
    render: overview,
  },
  cluster: {
    label: 'Cluster',
    title: 'Cluster',
    subtitle: '',
    render: cluster,
  },
  volumes: {
    label: 'Volumes',
    title: 'Volumes',
    subtitle: '',
    render: volumes,
  },
  operations: {
    label: 'Operations',
    title: 'Operations',
    subtitle: '',
    render: operations,
  },
  activity: {
    label: 'Activity',
    title: 'Activity',
    subtitle: '',
    render: activity,
  },
  access: {
    label: 'Access',
    title: 'Access',
    subtitle: '',
    render: access,
  },
};
const state = {
  session: null,
  authEpoch: 0,
  refreshController: null,
  authStatus: null,
  snapshot: null,
  clusterSnapshot: null,
  auditLog: null,
  pendingAdminOp: null,
  minutes: 15,
  query: '',
  devicePage: 1,
  operationPage: 1,
  operationQuery: '',
  operationState: '',
  auto: true,
  loading: false,
  offline: false,
  denied: false,
  booting: false,
  operation: null,
  placement: null,
  placementJSON: '',
  placementBusy: false,
  placementError: '',
  reconnecting: false,
  reconnectTimer: null,
  lastMarkup: '',
  timer: null,
};
const portal = createPortal({
  onSession: updateSession,
  onExpired: () => showLogin('Session expired or access denied.'),
  onLogout: () => logout(),
});
const closeQuickOpen = installQuickOpen({
  available: () => !!state.session && (!$('app-shell').hidden || !$('user-shell').hidden),
  toast,
  commands: () => {
    const admin = adminRoute();
    const adminPages = state.session?.is_admin
      ? Object.entries(pages).map(([key, { label }]) => ({
          label, group: 'Administrator', href: `#/admin/${key}`,
        }))
      : [];
    const userPages = [
      ['buckets', 'Buckets'], ['files', 'File shares'], ['registry', 'Registry'], ['account', 'Account'],
    ].map(([key, label]) => ({ label, group: 'User', href: `#/${key}` }));
    const current = admin && Object.hasOwn(pages, page()) ? `#/admin/${page()}` : portal.currentLink();
    const actions = [{ label: 'Refresh current page', group: 'Action', run: refresh }];
    if (current) actions.push({
      label: 'Copy page link', group: 'Action', run: async () => {
        const url = new URL('/console/', location.origin);
        url.hash = current;
        await navigator.clipboard.writeText(url.href);
        toast('Page link copied.');
      },
    });
    return [...(admin ? [...adminPages, ...userPages] : [...userPages, ...adminPages]),
      ...actions, ...portal.quickDestinations()];
  },
});
function updateSession(session) {
  if (
    !state.session ||
    state.session.csrf_token !== session.csrf_token ||
    state.session.principal !== session.principal ||
    state.session.role !== session.role ||
    state.session.permissions_revision !== session.permissions_revision ||
    state.session.is_admin !== (session.is_admin === true)
  ) {
    state.authEpoch++;
    resetPlacement();
    state.refreshController?.abort();
    state.loading = false;
    state.snapshot = null;
    state.clusterSnapshot = null;
    state.auditLog = null;
    state.pendingAdminOp = null;
    state.denied = false;
    state.devicePage = 1;
    state.operationPage = 1;
    state.operationQuery = '';
    state.operationState = '';
    closeQuickOpen();
    state.lastMarkup = '';
    $('view').replaceChildren();
  }
  state.session = {
    csrf_token: session.csrf_token,
    expires_at: session.expires_at,
    is_admin: session.is_admin === true,
    principal: session.principal,
    role: session.role,
    permissions_revision: session.permissions_revision,
  };
  $('admin-identity').textContent = session.principal || 'Account';
  portal.setSession(state.session);
}
function resetPlacement() {
  state.placement = null;
  state.placementJSON = '';
  state.placementBusy = false;
  state.placementError = '';
}
function adminRoute() {
  return navigation(location.hash, state.session?.is_admin).mode === 'admin';
}
async function activateRoute() {
  closeQuickOpen();
  if (!state.session) return;
  const route = navigation(location.hash, state.session.is_admin);
  if (route.denied) {
    toast('Administrator access required.');
    location.hash = '#/buckets';
  }
  const admin = route.mode === 'admin';
  $('app-shell').hidden = !admin;
  $('user-shell').hidden = admin;
  if (admin) {
    portal.stop();
    render();
    await refresh();
  } else {
    clearTimeout(state.timer);
    if ($('device-dialog').open) $('device-dialog').close();
    if ($('operation-dialog').open) $('operation-dialog').close();
    if ($('admin-op-dialog')?.open) $('admin-op-dialog').close();
    await portal.show(route.page, state.session);
  }
}
let toastTimer;
const mobileLayout = window.matchMedia('(max-width:800px)');
function syncSidebar() {
  const sidebar = document.querySelector('.sidebar');
  const closed = mobileLayout.matches && !document.body.classList.contains('sidebar-open');
  sidebar.inert = closed;
  if (closed) sidebar.setAttribute('aria-hidden', 'true');
  else sidebar.removeAttribute('aria-hidden');
}
mobileLayout.addEventListener('change', () => closeMenu());
syncSidebar();
function toast(message) {
  $('toast').textContent = message;
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($('toast').hidden = true), 3500);
}
function closeMenu() {
  document.body.classList.remove('sidebar-open');
  $('mobile-menu').setAttribute('aria-expanded', 'false');
  $('sidebar-overlay').hidden = true;
  syncSidebar();
}
function page() {
  return navigation(location.hash, state.session?.is_admin).page;
}
function render() {
  if (!adminRoute()) return;
  const name = page(),
    definition = Object.hasOwn(pages, name) ? pages[name] : null,
    s = state.snapshot;
  const focused = document.activeElement?.id;
  let selection;
  if (['device-search', 'operation-search'].includes(focused))
    selection = [$(focused).selectionStart, $(focused).selectionEnd];
  $('page-title').textContent = definition?.title || 'Page not found';
  document.querySelector('.page-heading').hidden = !definition;
  document.title = `${definition?.title || 'Page not found'} · Gamja`;
  $('page-subtitle').textContent = definition?.subtitle || '';
  $('page-subtitle').hidden = !definition?.subtitle;
  $('breadcrumb-page').textContent = definition?.label || '404';
  $('export').disabled = !s || !definition;
  document.querySelectorAll('[data-nav]').forEach((a) => {
    const selected = a.dataset.nav === name;
    a.classList.toggle('active', selected);
    if (selected) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  const markup = !definition
    ? stateView('not-found', { full: true })
    : state.denied
      ? stateView('denied')
      : s
        ? definition.render(s, state)
        : stateView(state.offline ? 'offline' : 'connecting');
  if (state.lastMarkup !== markup) {
    const active = document.activeElement;
    const paging = active?.closest('[data-page-scope]');
    const restore = active?.closest('#view button')?.outerHTML;
    $('view').innerHTML = markup;
    state.lastMarkup = markup;
    if (paging) restorePageFocus($('view'), paging.dataset.pageScope, paging.dataset.pageAction);
    else if (restore)
      [...$('view').querySelectorAll('button')]
        .find((b) => b.outerHTML === restore)
        ?.focus({ preventScroll: true });
  }
  $('global-notices').innerHTML = s ? notices(s.notices) : '';
  document.querySelector('.node-status').classList.toggle('is-offline', state.offline);
  $('connection-error').hidden = !state.offline || !s;
  if (state.offline && s) {
    $('connection-error').innerHTML =
      '<span><strong>Connection lost.</strong> Showing the last sample.</span><button class="text-button" data-retry="telemetry">Retry now</button>';
  }
  if (!s) {
    $('sidebar-health').textContent = state.offline ? 'Disconnected' : 'Connecting';
    $('last-updated').textContent = state.offline ? 'No telemetry' : 'Connecting';
    return;
  }
  $('nav-device-count').textContent = s.devices.length;
  $('sidebar-health').textContent = state.offline
    ? 'Disconnected'
    : { ready: 'Ready', draining: 'Draining', fenced: 'Fenced' }[s.runtime.state] ||
      s.runtime.state;
  $('sidebar-version').textContent = `v${s.runtime.version}`;
  $('footer-version').textContent = `v${s.runtime.version}`;
  $('last-updated').textContent =
    `${state.offline ? 'Last sample · ' : ''}${age(s.captured_at_ms)}`;
  $('preview-banner').hidden = s.source !== 'preview';
  if (['device-search', 'operation-search', 'operation-state'].includes(focused) && $(focused)) {
    $(focused).focus({ preventScroll: true });
    if (selection) $(focused).setSelectionRange(...selection);
  }
}
function schedule() {
  clearTimeout(state.timer);
  if (state.auto && !document.hidden && state.session && adminRoute())
    state.timer = setTimeout(refresh, 5000);
}
async function showLogin(message = '') {
  closeQuickOpen();
  state.authEpoch++;
  resetPlacement();
  state.refreshController?.abort();
  state.loading = false;
  state.session = null;
  $('admin-identity').textContent = '';
  state.reconnecting = false;
  clearTimeout(state.reconnectTimer);
  document.title = 'Sign in · Gamja';
  state.snapshot = null;
  clearTimeout(state.timer);
  $('app-shell').hidden = true;
  $('user-shell').hidden = true;
  portal.stop(true);
  $('view').replaceChildren();
  state.lastMarkup = '';
  $('boot-screen').hidden = true;
  $('login-screen').hidden = false;
  if ($('device-dialog').open) $('device-dialog').close();
  if ($('operation-dialog').open) $('operation-dialog').close();
  closeMenu();
  $('login-error').textContent = message;
  $('login-error').hidden = !message;
  try {
    state.authStatus = await api.getAuthStatus();
    const a = state.authStatus,
      local = a.local_admin_initialized && !a.local_admin_disabled;
    $('oidc-login').hidden = !a.oidc_configured;
    $('login-form').hidden = !local;
    $('login-divider').hidden = !(local && a.oidc_configured);
    $('login-unavailable').hidden = local || a.oidc_configured;
  } catch {
    showConnectionFailure();
  }
}
function showConnectionFailure() {
  document.title = 'Connection unavailable · Gamja';
  $('login-screen').hidden = true;
  $('app-shell').hidden = true;
  $('boot-screen').hidden = false;
  $('boot-content').innerHTML = stateView('offline', { session: true, full: true });
}
async function connect() {
  if (state.booting) return;
  state.booting = true;
  document.title = 'Connecting · Gamja';
  $('boot-screen').hidden = false;
  $('boot-content').innerHTML = stateView('connecting', { session: true, full: true });
  try {
    await enter(await api.getSession());
  } catch (error) {
    if (error.status === 401 || error.status === 403) await showLogin();
    else showConnectionFailure();
  } finally {
    state.booting = false;
  }
}
async function refresh() {
  if (!adminRoute()) return portal.refresh();
  if (state.loading || !state.session) return;
  state.loading = true;
  const epoch = state.authEpoch;
  const controller = new AbortController();
  state.refreshController = controller;
  if (!state.snapshot) {
    state.offline = false;
    render();
  }
  $('refresh').disabled = true;
  $('refresh').setAttribute('aria-busy', 'true');
  try {
    const snapshot = await api.getSnapshot({ signal: controller.signal });
    if (epoch !== state.authEpoch || !adminRoute()) return;
    state.snapshot = snapshot;
    state.denied = false;
    try {
      state.authStatus = await api.getAuthStatus({ signal: controller.signal });
    } catch {
      state.authStatus = null;
    }
    if (page() === 'cluster') {
      try {
        state.clusterSnapshot = await api.getClusterSnapshot({ signal: controller.signal });
      } catch {
        state.clusterSnapshot = null;
      }
      try {
        state.auditLog = await api.getAuditLog({}, { signal: controller.signal });
      } catch {
        state.auditLog = null;
      }
    }
    if (epoch !== state.authEpoch || !adminRoute()) return;
    state.offline = false;
    render();
  } catch (error) {
    if (epoch !== state.authEpoch || !adminRoute()) return;
    if (error.status === 401 || error.status === 403) {
      try {
        const session = await api.getSession();
        if (!session.is_admin) {
          updateSession(session);
          state.snapshot = null;
          $('view').replaceChildren();
          state.lastMarkup = '';
          location.hash = '#/buckets';
          await activateRoute();
          return;
        }
        updateSession(session);
        state.snapshot = null;
        state.denied = true;
        state.offline = false;
        render();
        return;
      } catch {}
      await showLogin('Session expired or access denied.');
    } else {
      state.offline = true;
      render();
    }
  } finally {
    if (epoch === state.authEpoch) {
      state.loading = false;
      $('refresh').disabled = false;
      $('refresh').removeAttribute('aria-busy');
      schedule();
    }
  }
}
async function enter(session) {
  updateSession(session);
  $('login-password').value = '';
  $('login-screen').hidden = true;
  $('boot-screen').hidden = true;
  if (!state.session.is_admin) {
    state.snapshot = null;
    $('view').replaceChildren();
    state.lastMarkup = '';
  }
  try {
    state.authStatus = await api.getAuthStatus();
  } catch {
    state.authStatus = null;
  }
  await activateRoute();
}

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('login-submit').disabled = true;
  $('login-error').hidden = true;
  try {
    const response = await api.login($('login-password').value);
    $('login-password').value = '';
    await enter(response);
  } catch (error) {
    $('login-password').value = '';
    $('login-error').textContent =
      error.status === 429
        ? 'Too many attempts. Retry later.'
        : !error.status || error.status >= 500
          ? 'Authentication unavailable.'
          : 'Invalid credentials or access denied.';
    $('login-error').hidden = false;
    $('login-password').focus();
  } finally {
    $('login-submit').disabled = false;
  }
});
$('refresh').addEventListener('click', refresh);
document.addEventListener('click', (event) => {
  const retry = event.target.closest('[data-retry]');
  if (retry?.dataset.retry === 'session') connect();
  if (retry?.dataset.retry === 'telemetry') refresh();
});
$('auto-refresh').addEventListener('click', () => {
  state.auto = !state.auto;
  $('auto-refresh').textContent = `Auto-refresh ${state.auto ? 'on' : 'off'}`;
  $('auto-refresh').setAttribute('aria-pressed', String(state.auto));
  if (state.auto) refresh();
  else clearTimeout(state.timer);
});
async function logout() {
  if (!state.session) return;
  $('logout').disabled = true;
  try {
    await api.logout(state.session.csrf_token);
    await showLogin();
  } catch {
    toast('Sign out failed.');
  } finally {
    $('logout').disabled = false;
  }
}
$('logout').addEventListener('click', logout);
function downloadJSON(json, filename) {
  const blob = new Blob([json], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$('export').addEventListener('click', () => {
  if (!state.snapshot) return;
  downloadJSON(
    JSON.stringify(state.snapshot, null, 2),
    `gamja-snapshot-${new Date(state.snapshot.captured_at_ms).toISOString().replace(/[:.]/g, '-')}.json`,
  );
  toast('Snapshot exported.');
});
$('view').addEventListener('submit', async (event) => {
  if (event.target.id !== 'placement-form') return;
  event.preventDefault();
  if (!state.session || state.placementBusy || !state.snapshot?.management?.includes('plan_placement')) return;
  const file = $('placement-file').files[0];
  resetPlacement();
  if (!file || !file.size || file.size > 64 * 1024) {
    state.placementError = 'Choose an inventory JSON file no larger than 64 KiB.';
    render();
    return;
  }
  const auth = state.authEpoch;
  state.placementBusy = true;
  render();
  try {
    const json = await api.previewPlacement(file, state.session.csrf_token);
    if (auth !== state.authEpoch) return;
    state.placement = JSON.parse(json);
    state.placementJSON = json;
  } catch (error) {
    if (auth !== state.authEpoch) return;
    state.placementError = ({
      400: 'Check the inventory JSON, Pool IDs and revision.',
      401: 'Sign in again to preview placement.',
      403: 'This session does not have permission to preview placement.',
      409: 'A management operation is active. Wait for it to finish, then try again.',
      429: 'No placement fits the capacity in this inventory.',
    })[error.status] || 'Placement preview could not be completed.';
  } finally {
    if (auth === state.authEpoch) {
      state.placementBusy = false;
      render();
    }
  }
});
$('mobile-menu').addEventListener('click', () => {
  const open = document.body.classList.toggle('sidebar-open');
  $('mobile-menu').setAttribute('aria-expanded', String(open));
  $('sidebar-overlay').hidden = !open;
  syncSidebar();
});
$('sidebar-overlay').addEventListener('click', closeMenu);
$('close-device').addEventListener('click', () => $('device-dialog').close());
$('operation-close').addEventListener('click', () => $('operation-dialog').close());
$('admin-op-close')?.addEventListener('click', () => {
  state.pendingAdminOp = null;
  $('admin-op-dialog').close();
});
$('admin-op-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!state.session || !state.pendingAdminOp) return;
  $('admin-op-submit').disabled = true;
  $('admin-op-error').hidden = true;
  try {
    const { op, preview } = state.pendingAdminOp;
    const reply = await api.executeAdminOp(
      op,
      preview.confirmation_token,
      $('admin-op-confirmation').value.trim(),
      state.session.csrf_token,
    );
    state.pendingAdminOp = null;
    $('admin-op-dialog').close();
    toast(
      reply.ok
        ? `Executed (audit #${reply.audit_seq}).`
        : `Completed with error (audit #${reply.audit_seq}): ${reply.detail}`,
    );
    await refresh();
  } catch (error) {
    $('admin-op-error').textContent =
      error.status === 401 || error.status === 403
        ? 'Permission denied or expired confirmation token.'
        : 'Operation rejected. Check the typed confirmation target.';
    $('admin-op-error').hidden = false;
  } finally {
    $('admin-op-submit').disabled = false;
  }
});
function imageCapacity() {
  const field = $('operation-capacity');
  if (!field) return;
  if (['join', 'replace'].includes(state.operation)) {
    const index = Number($('operation-candidate').value);
    const status = state.snapshot.candidate_states?.[index];
    field.required = ['new_image_path', 'unverified_image'].includes(status);
    field.disabled = status === 'unverified_device';
    if (field.disabled) field.value = '';
    return;
  }
  if (state.operation !== 'grow') return;
  const device = state.snapshot.devices.find((d) => String(d.id) === $('operation-device').value);
  const image = device?.kind === 'image';
  $('operation-capacity').disabled = !image;
  $('operation-capacity').required = image;
  if (image) {
    const current = Math.ceil(
      Math.max(device.capacity_bytes, device.observed_capacity_bytes) / 1048576,
    );
    $('operation-capacity').min = current;
    $('operation-capacity').value = current;
  } else $('operation-capacity').value = '';
}
async function reconnect(previous) {
  if (!state.reconnecting) return;
  try {
    const session = await api.getSession();
    if (!session.is_admin) {
      state.reconnecting = false;
      updateSession(session);
      state.snapshot = null;
      location.hash = '#/buckets';
      await activateRoute();
      return;
    }
    const snapshot = await api.getSnapshot();
    if (snapshot.runtime.started_at_ms !== previous) {
      state.reconnecting = false;
      location.reload();
      return;
    }
  } catch (error) {
    if (error.status === 401 || error.status === 403) {
      state.reconnecting = false;
      $('operation-dialog').close();
      await showLogin('Sign in after owner restart.');
      return;
    }
  }
  state.reconnectTimer = setTimeout(() => reconnect(previous), 2000);
}
$('operation-fields').addEventListener('change', (event) => {
  if (['operation-device', 'operation-candidate'].includes(event.target.id)) imageCapacity();
});
$('operation-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!state.session || !state.snapshot) return;
  $('operation-submit').disabled = true;
  $('operation-error').hidden = true;
  try {
    const command = { operation: state.operation };
    if (['grow', 'replace', 'remove'].includes(command.operation))
      command.device = Number($('operation-device').value);
    if (['join', 'replace'].includes(command.operation))
      command.candidate = Number($('operation-candidate').value);
    if (['grow', 'join', 'replace'].includes(command.operation)) {
      const value = $('operation-capacity').value;
      command.capacity = value ? Number(value) * 1048576 : null;
      if (
        command.capacity !== null &&
        (!Number.isSafeInteger(command.capacity) || command.capacity <= 0)
      )
        throw new Error('Enter a valid capacity.');
    }
    const job = await api.operate(
      command,
      $('operation-confirmation').value,
      state.session.csrf_token,
    );
    if (job.state === 'failed') throw new Error(job.detail);
    if (['drain', 'handoff', 'restart', 'replace', 'remove'].includes(command.operation)) {
      $('operation-fields').textContent = job.detail;
      $('operation-confirmation').hidden = true;
      $('operation-confirm-label').hidden = true;
      $('operation-submit').hidden = true;
      state.auto = false;
      clearTimeout(state.timer);
      if (['restart', 'replace', 'remove'].includes(command.operation)) {
        state.reconnecting = true;
        reconnect(state.snapshot.runtime.started_at_ms);
      }
      return;
    }
    $('operation-dialog').close();
    state.snapshot.jobs = [job, ...state.snapshot.jobs.filter((j) => j.id !== job.id)].slice(0, 16);
    location.hash = '#/admin/activity';
    render();
    toast('Operation started.');
  } catch (error) {
    $('operation-error').textContent =
      error.status === 409
        ? 'Another operation is running.'
        : error.status
          ? 'Operation rejected. Check the volume ID, permissions and current state.'
          : error.message;
    $('operation-error').hidden = false;
  } finally {
    $('operation-submit').disabled = false;
  }
});
$('view').addEventListener('input', (event) => {
  if (event.target.id === 'device-search') {
    state.query = event.target.value;
    state.devicePage = 1;
    render();
  }
  if (event.target.id === 'operation-search' && !event.isComposing) {
    state.operationQuery = event.target.value;
    state.operationPage = 1;
    render();
  }
});
$('view').addEventListener('change', (event) => {
  if (event.target.id !== 'operation-state') return;
  state.operationState = event.target.value;
  state.operationPage = 1;
  render();
});
$('view').addEventListener('click', (event) => {
  if (event.target.closest('[data-download-placement]')) {
    if (state.placementJSON && state.snapshot?.management?.includes('plan_placement'))
      downloadJSON(state.placementJSON, 'gamja-placement-plan.json');
    return;
  }
  if (event.target.closest('[data-placement-example]')) {
    if (state.snapshot?.management?.includes('plan_placement')) {
      downloadJSON(JSON.stringify({
        revision: 1,
        pools: [{
          pool: '01000000000000000000000000000000',
          node: 'example-node',
          capacity_bytes: 107374182400,
          unavailable_bytes: 10737418240,
          protocols: ['s3'],
        }],
        units: [{ id: { protocol: 's3', resource: 'example-bucket', shard: 0 }, bytes: 1073741824 }],
        drain_nodes: [],
      }, null, 2), 'gamja-inventory-example.json');
    }
    return;
  }
  const copyPool = event.target.closest('[data-copy-pool]');
  if (copyPool) {
    const id = state.snapshot?.volume.id;
    if (/^[0-9a-f]{32}$/i.test(id || '') && navigator.clipboard) {
      const value = copyPool.dataset.copyPool === 'helm'
        ? `storage:\n  expectedPoolId: "${id}"`
        : `expected_pool_id = "${id}"`;
      navigator.clipboard.writeText(value).then(
        () => toast('Reconnect setting copied.'),
        () => toast('Could not copy the reconnect setting.'),
      );
    } else toast('Could not copy the reconnect setting.');
    return;
  }
  const paging = event.target.closest('[data-page-scope]');
  if (paging && !paging.disabled) {
    const key = { Devices: 'devicePage', Operations: 'operationPage' }[paging.dataset.pageScope];
    const page = Number(paging.dataset.page);
    if (key && Number.isSafeInteger(page) && page > 0) {
      state[key] = page;
      render();
    }
    return;
  }
  const clusterOp = event.target.closest('[data-cluster-op]');
  if (clusterOp && state.session) {
    const action = clusterOp.dataset.clusterOp;
    const target = clusterOp.dataset.target || '';
    const op = buildAdminOp(action, target, {
      group: clusterOp.dataset.group,
      expected_term: clusterOp.dataset.expectedTerm,
      new_term: clusterOp.dataset.newTerm,
      min_required_order: clusterOp.dataset.minOrder,
      token_id: clusterOp.dataset.tokenId,
      role: clusterOp.dataset.role,
    });
    clusterOp.disabled = true;
    api
      .previewAdminOp(op, state.session.csrf_token)
      .then((preview) => {
        state.pendingAdminOp = { op, preview };
        $('admin-op-title').textContent = `Confirm ${preview.action}`;
        $('admin-op-preview').innerHTML = previewSummary(preview);
        $('admin-op-expected').textContent = preview.expected_confirmation;
        $('admin-op-confirmation').value = '';
        $('admin-op-error').hidden = true;
        $('admin-op-dialog').showModal();
      })
      .catch(() => {
        toast('Could not prepare operation preview.');
      })
      .finally(() => {
        clusterOp.disabled = false;
      });
    return;
  }
  const manage = event.target.closest('[data-manage]');
  if (manage && state.snapshot && state.session) {
    const name = manage.dataset.manage;
    if (!(state.snapshot.management || []).includes(name)) return;
    if (name === 'analyze') {
      manage.disabled = true;
      api
        .operate({ operation: name }, '', state.session.csrf_token)
        .then((job) => {
          state.snapshot.jobs = [job, ...state.snapshot.jobs.filter((j) => j.id !== job.id)].slice(
            0,
            16,
          );
          location.hash = '#/admin/activity';
          render();
          toast('Analysis started.');
        })
        .catch(() => {
          toast('Analysis could not start.');
          manage.disabled = false;
        });
      return;
    }
    state.operation = name;
    $('operation-title').textContent = {
      grow: 'Expand device',
      join: 'Add device',
      drain: 'Drain owner',
      handoff: 'Prepare handoff',
      restart: 'Restart owner',
      replace: 'Replace device',
      remove: 'Remove device',
    }[name];
    $('operation-fields').innerHTML = operationFields(state.snapshot, name);
    $('operation-volume').textContent = state.snapshot.volume.id;
    $('operation-confirmation').value = '';
    $('operation-confirmation').hidden = false;
    $('operation-confirm-label').hidden = false;
    $('operation-submit').hidden = false;
    $('operation-error').hidden = true;
    imageCapacity();
    enhanceSelects($('operation-fields'));
    $('operation-dialog').showModal();
    return;
  }
  const range = event.target.closest('[data-range]');
  if (range) {
    state.minutes = Number(range.dataset.range);
    render();
    return;
  }
  const button = event.target.closest('[data-device]');
  if (button && state.snapshot) {
    const device = state.snapshot.devices.find((d) => String(d.id) === button.dataset.device);
    if (device) {
      $('device-dialog-title').textContent = `device-${String(device.id).padStart(2, '0')}`;
      $('device-details').innerHTML = deviceDetails(device);
      $('device-dialog').showModal();
    }
  }
});
window.addEventListener('hashchange', () => {
  closeMenu();
  activateRoute();
});
document.addEventListener('visibilitychange', () => {
  if (document.hidden) clearTimeout(state.timer);
  else if (state.auto && state.session) refresh();
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') closeMenu();
});
await connect();
setInterval(() => {
  if (!document.hidden && state.snapshot)
    $('last-updated').textContent =
      `${state.offline ? 'Last sample · ' : ''}${age(state.snapshot.captured_at_ms)}`;
}, 1000);

installTooltips();
