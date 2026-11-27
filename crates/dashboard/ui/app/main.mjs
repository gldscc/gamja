import { installTooltips } from './controls/tooltip.mjs';
import { restorePageFocus } from './controls/pagination.mjs';
import * as api from './api.mjs';
import { age, escapeHtml as e } from './format.mjs';
import { setLocale, applyStaticI18n, t } from './i18n.mjs';
import { overview } from './views/overview.mjs';
import { buildAdminOp, cluster, previewSummary } from './views/cluster.mjs';
import { volumes, deviceDetails } from './views/volumes.mjs';
import { activity } from './views/activity.mjs';
import { access } from './views/access.mjs';
import { stateView } from './views/states.mjs';
import { notices } from './views/shared.mjs';
import { operationFields } from './views/management.mjs';
import { createPortal } from './user/main.mjs';
import { syncProfileRail } from './user/views.mjs';
import { navigation } from './user/navigation.mjs';
import { enhanceSelects, syncSelect } from './controls/select.mjs';
import { installQuickOpen } from './controls/quick-open.mjs';

const $ = (id) => document.getElementById(id);

const pages = {
  overview: { label: 'Overview', title: 'Overview', subtitle: '', render: overview },
  cluster: { label: 'Nodes', title: 'Nodes', subtitle: '', render: cluster },
  nodes: { label: 'Nodes', title: 'Nodes', subtitle: '', render: cluster },
  volumes: { label: 'Pool', title: 'Pool', subtitle: '', render: volumes },
  pool: { label: 'Pool', title: 'Pool', subtitle: '', render: volumes },
  operations: { label: 'Pool', title: 'Pool', subtitle: '', render: volumes },
  activity: { label: 'Activity', title: 'Activity', subtitle: '', render: activity },
  access: { label: 'Access', title: 'Access', subtitle: '', render: access },
};

const MASTER_SELECTORS = [
  { listAttr: 'data-select-node', detailAttr: 'data-detail-node', stateKey: 'selectedNode' },
  {
    listAttr: 'data-select-device',
    detailAttr: 'data-detail-device',
    stateKey: 'selectedDevice',
    cast: Number,
  },
  { listAttr: 'data-select-job', detailAttr: 'data-detail-job', stateKey: 'selectedJob' },
  { listAttr: 'data-select-audit', detailAttr: 'data-detail-audit', stateKey: 'selectedAudit' },
  {
    listAttr: 'data-select-scim-user',
    detailAttr: 'data-detail-scim-user',
    stateKey: 'selectedScimUser',
  },
  {
    listAttr: 'data-select-usage',
    detailAttr: 'data-detail-usage',
    stateKey: 'selectedUsage',
  },
  {
    listAttr: 'data-select-table',
    detailAttr: 'data-detail-table',
    stateKey: 'selectedTable',
  },
];

const SEARCH_FILTERS = {
  'device-search': { key: 'query', resetPage: 'devicePage', immediate: true },
  'node-search': { key: 'nodeQuery', resetPage: 'nodePage' },
  'table-search': { key: 'tableQuery', resetPage: 'tablePage' },
  'audit-search': { key: 'auditQuery', resetPage: 'auditPage' },
  'scim-search': { key: 'scimQuery', resetPage: 'scimUserPage' },
  'operation-search': { key: 'operationQuery', resetPage: 'operationPage' },
  'rbac-search': { key: 'rbacQuery', resetPage: 'rbacRulePage' },
  'usage-search': { key: 'usageQuery', resetPage: 'usagePage' },
};

const SELECT_FILTERS = {
  'node-state-filter': { key: 'nodeState', resetPage: 'nodePage' },
  'table-feature-filter': { key: 'tableFilter', resetPage: 'tablePage' },
  'device-state-filter': { key: 'deviceFilter', resetPage: 'devicePage' },
  'audit-outcome-filter': { key: 'auditOutcome', resetPage: 'auditPage' },
  'scim-status-filter': { key: 'scimStatus', resetPage: 'scimUserPage' },
  'operation-state': { key: 'operationState', resetPage: 'operationPage' },
  'rbac-effect-filter': { key: 'rbacEffect', resetPage: 'rbacRulePage' },
  'usage-kind-filter': { key: 'usageKind', resetPage: 'usagePage' },
};

const PAGE_SCOPES = {
  OverviewDevices: 'overviewDevicePage',
  OverviewServices: 'overviewServicePage',
  Nodes: 'nodePage',
  Tables: 'tablePage',
  NodeDisks: 'nodeDiskPage',
  Controllers: 'controllerPage',
  JoinTokens: 'joinTokenPage',
  ClusterAudit: 'clusterAuditPage',
  Devices: 'devicePage',
  StorageUsage: 'usagePage',
  Operations: 'operationPage',
  Audit: 'auditPage',
  ScimUsers: 'scimUserPage',
  ScimGroups: 'scimGroupPage',
  ScimTokens: 'scimTokenPage',
  RbacRules: 'rbacRulePage',
  OutboxEvents: 'outboxPage',
  Hooks: 'hooksPage',
  HookDlq: 'hookDlqPage',
  AutopilotIncidents: 'autopilotIncidentPage',
  AutopilotCards: 'autopilotCardPage',
  AutopilotAudit: 'autopilotAuditPage',
};

function canonicalPage(name) {
  if (name === 'nodes') return 'cluster';
  if (name === 'pool' || name === 'operations') return 'volumes';
  return name;
}

const state = {
  session: null,
  authEpoch: 0,
  refreshController: null,
  authStatus: null,
  snapshot: null,
  clusterSnapshot: null,
  auditLog: null,
  rbacPolicy: null,
  rbacDraft: null,
  rbacFeedback: '',
  rbacQuery: '',
  rbacEffect: '',
  rbacRulePage: 1,
  directory: null,
  issuedScimToken: null,
  pendingAdminOp: null,
  minutes: 15,
  query: '',
  deviceFilter: '',
  selectedDevice: null,
  nodeQuery: '',
  nodeState: '',
  nodePage: 1,
  tableQuery: '',
  tableFilter: '',
  tablePage: 1,
  selectedTable: null,
  nodeDiskPage: 1,
  controllerPage: 1,
  joinTokenPage: 1,
  clusterAuditPage: 1,
  selectedNode: null,
  selectedJob: null,
  auditQuery: '',
  auditOutcome: '',
  auditPage: 1,
  selectedAudit: null,
  scimQuery: '',
  scimStatus: '',
  scimUserPage: 1,
  scimGroupPage: 1,
  scimTokenPage: 1,
  selectedScimUser: null,
  overviewDevicePage: 1,
  overviewServicePage: 1,
  devicePage: 1,
  usagePage: 1,
  usageQuery: '',
  usageKind: '',
  selectedUsage: null,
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
  placementPreset: 'current',
  placementJSON: '',
  placementBusy: false,
  placementError: '',
  reconnecting: false,
  reconnectTimer: null,
  lastMarkup: '',
  timer: null,
  erasureStatus: null,
  opsTelemetry: null,
  telemetryWindow: '1m',
  outboxEvents: [],
  outboxPage: 1,
  hooksList: [],
  hooksPage: 1,
  hookDlq: [],
  hookDlqPage: 1,
  autopilotStatus: null,
  autopilotAnswer: null,
  autopilotBusy: false,
  autopilotIncidentPage: 1,
  autopilotCardPage: 1,
  autopilotAuditPage: 1,
  eventsStreaming: false,
  eventSource: null,
  workbenchMode: 'hybrid',
  workbenchTable: '',
  workbenchDenseIndex: '',
  workbenchDenseVec: '',
  workbenchSparseIndex: '',
  workbenchTextQuery: '',
  workbenchFusion: 'rrf',
  workbenchMultiVecIndex: '',
  workbenchMultiVec: '[[0.1, 0.2], [0.3, 0.4]]',
  workbenchPayloadAttr: '',
  workbenchPayloadOp: '',
  workbenchPayloadVal: '',
  workbenchPayloadMax: '',
  workbenchTopK: 10,
  workbenchExplain: true,
  workbenchBusy: false,
  workbenchError: '',
  workbenchResult: null,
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
          label,
          group: 'Administrator',
          href: `#/admin/${key}`,
        }))
      : [];
    const userPages = [
      ['buckets', 'Buckets'],
      ['files', 'File shares'],
      ['registry', 'Registry'],
      ['account', 'Account'],
    ].map(([key, label]) => ({ label, group: 'User', href: `#/${key}` }));
    const current =
      admin && Object.hasOwn(pages, page()) ? `#/admin/${page()}` : portal.currentLink();
    const actions = [{ label: 'Refresh current page', group: 'Action', run: refresh }];
    if (current)
      actions.push({
        label: 'Copy page link',
        group: 'Action',
        run: async () => {
          const url = new URL('/console/', location.origin);
          url.hash = current;
          await navigator.clipboard.writeText(url.href);
          toast('Page link copied.');
        },
      });
    return [
      ...(admin ? [...adminPages, ...userPages] : [...userPages, ...adminPages]),
      ...actions,
      ...portal.quickDestinations(),
    ];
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
    state.rbacPolicy = null;
    state.rbacDraft = null;
    state.rbacFeedback = '';
    state.rbacQuery = '';
    state.rbacEffect = '';
    state.directory = null;
    state.issuedScimToken = null;
    state.pendingAdminOp = null;
    state.denied = false;
    for (const key of Object.values(PAGE_SCOPES)) state[key] = 1;
    state.usageQuery = '';
    state.usageKind = '';
    state.selectedUsage = null;
    state.operationQuery = '';
    state.operationState = '';
    stopEventStream();
    state.erasureStatus = null;
    state.opsTelemetry = null;
    state.outboxEvents = [];
    state.hooksList = [];
    state.hookDlq = [];
    state.autopilotStatus = null;
    state.autopilotAnswer = null;
    state.autopilotBusy = false;
    state.workbenchError = '';
    state.workbenchResult = null;
    state.workbenchBusy = false;
    closeQuickOpen();
    state.lastMarkup = '';
    $('view').replaceChildren();
  }
  state.session = {
    csrf_token: session.csrf_token,
    expires_at: session.expires_at,
    is_admin: session.is_admin === true,
    principal: session.principal,
    provider: session.provider || null,
    role: session.role,
    permissions_revision: session.permissions_revision,
    viewer_range: session.viewer_range || null,
  };
  syncProfileRail(state.session, { prefix: 'admin', admin: true });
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
  document.querySelectorAll('[data-space-select]').forEach((sel) => {
    sel.value = admin ? 'admin' : 'user';
    syncSelect(sel);
  });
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
  const focused = document.activeElement?.id || '';
  let selection;
  if (Object.hasOwn(SEARCH_FILTERS, focused) && $(focused)) {
    selection = [$(focused).selectionStart, $(focused).selectionEnd];
  }
  const activeNav = canonicalPage(name);
  const pageLabel = definition
    ? t(`nav.${name}`, definition.title)
    : t('nav.not_found', 'Page not found');
  $('page-title').textContent = pageLabel;
  document.querySelector('.page-heading').hidden = !definition;
  document.title = `${pageLabel} · Gamja`;
  $('page-subtitle').textContent = definition?.subtitle || '';
  $('page-subtitle').hidden = !definition?.subtitle;
  $('breadcrumb-page').textContent = definition ? t(`nav.${name}`, definition.label) : '404';
  applyStaticI18n();
  $('export').disabled = !s || !definition;
  document.querySelectorAll('[data-nav]').forEach((a) => {
    const selected = a.dataset.nav === activeNav;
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
    enhanceSelects($('view'));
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
  if (
    (Object.hasOwn(SEARCH_FILTERS, focused) || Object.hasOwn(SELECT_FILTERS, focused)) &&
    $(focused)
  ) {
    $(focused).focus({ preventScroll: true });
    if (selection && typeof $(focused).setSelectionRange === 'function')
      $(focused).setSelectionRange(...selection);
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
  syncProfileRail(null, { prefix: 'admin', admin: true });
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
  applyStaticI18n();
  if ($('device-dialog').open) $('device-dialog').close();
  if ($('operation-dialog').open) $('operation-dialog').close();
  closeMenu();
  $('login-error').textContent = message;
  $('login-error').hidden = !message;
  try {
    state.authStatus = await api.getAuthStatus();
    const a = state.authStatus,
      local = a.local_admin_initialized && !a.local_admin_disabled,
      sso = !!(a.oidc_configured || a.saml_configured);
    $('oidc-login').hidden = !a.oidc_configured;
    if ($('saml-login')) {
      $('saml-login').hidden = !a.saml_configured;
      if (a.saml_label) $('saml-login').textContent = `Sign in with ${a.saml_label}`;
    }
    $('login-form').hidden = !local;
    $('login-divider').hidden = !(local && sso);
    $('login-unavailable').hidden = local || sso;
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
    const curPage = canonicalPage(page());
    if (curPage === 'overview' || curPage === 'cluster') {
      try {
        state.erasureStatus = await api.getErasureStatus({ signal: controller.signal });
      } catch {
        state.erasureStatus = null;
      }
    }
    if (curPage === 'cluster') {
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
    if (curPage === 'activity') {
      try {
        state.auditLog = await api.getAuditLog({}, { signal: controller.signal });
      } catch {
        state.auditLog = null;
      }
      await refreshOpsAndAutopilot(controller.signal);
    }
    if (curPage === 'access') {
      try {
        state.rbacPolicy = await api.getRbac();
      } catch {
        state.rbacPolicy = null;
      }
      try {
        state.directory = await api.getDirectory({ signal: controller.signal });
      } catch {
        state.directory = null;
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

document.addEventListener('change', (event) => {
  if (event.target.matches('[data-space-select]')) {
    const next = event.target.value;
    document.querySelectorAll('[data-space-select]').forEach((sel) => {
      sel.value = next;
      syncSelect(sel);
    });
    location.hash = next === 'admin' ? '#/admin/overview' : '#/buckets';
    return;
  }
  if (event.target.matches('[data-lang-select]')) {
    setLocale(event.target.value);
    document.querySelectorAll('[data-lang-select]').forEach((sel) => syncSelect(sel));
    syncProfileRail(state.session, { prefix: 'admin', admin: true });
    if (adminRoute()) {
      state.lastMarkup = '';
      render();
    } else {
      portal.refresh();
    }
  }
});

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

function stopEventStream() {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
  state.eventsStreaming = false;
}

function toggleEventStream() {
  if (state.eventsStreaming) {
    stopEventStream();
    render();
    return;
  }
  if (typeof EventSource === 'undefined') {
    toast('Live stream unavailable in this environment.');
    return;
  }
  const latestSeq = state.outboxEvents.reduce((m, r) => Math.max(m, Number(r.seq) || 0), 0);
  const src = new EventSource(`/console/api/events/stream?since_seq=${latestSeq}`);
  state.eventSource = src;
  state.eventsStreaming = true;
  src.addEventListener('cloudevent', (ev) => {
    try {
      const rec = JSON.parse(ev.data);
      if (rec && !state.outboxEvents.some((x) => x.seq === rec.seq)) {
        state.outboxEvents = [...state.outboxEvents, rec].slice(-200);
        render();
      }
    } catch {}
  });
  src.onerror = () => {
    stopEventStream();
    render();
  };
  render();
}

async function refreshOpsAndAutopilot(signal) {
  const opts = signal ? { signal } : {};
  const [telRes, outRes, hooksRes, dlqRes, apRes] = await Promise.allSettled([
    api.getOpsTelemetry(state.telemetryWindow, opts),
    api.getOutboxEvents({ since_seq: 0, limit: 50 }, opts),
    api.getHooks(opts),
    api.getHookDlq(opts),
    api.getAutopilotStatus(opts),
  ]);
  if (telRes.status === 'fulfilled') state.opsTelemetry = telRes.value;
  if (outRes.status === 'fulfilled') state.outboxEvents = outRes.value?.events || [];
  if (hooksRes.status === 'fulfilled') state.hooksList = hooksRes.value?.hooks || [];
  if (dlqRes.status === 'fulfilled') state.hookDlq = dlqRes.value?.entries || [];
  if (apRes.status === 'fulfilled') state.autopilotStatus = apRes.value;
}

$('view').addEventListener('submit', async (event) => {
  if (event.target.id === 'workbench-query-form') {
    event.preventDefault();
    if (!state.session || state.workbenchBusy) return;
    const tableName = $('wb-table')?.value || state.workbenchTable || state.selectedTable || '';
    if (!tableName) return;
    state.workbenchTable = tableName;
    state.workbenchTopK = Math.max(1, Math.min(1024, Number($('wb-top-k')?.value) || 10));
    state.workbenchExplain = $('wb-explain')?.checked !== false;
    state.workbenchPayloadAttr = $('wb-payload-attr')?.value || '';
    state.workbenchPayloadOp = $('wb-payload-op')?.value || '';
    state.workbenchPayloadVal = $('wb-payload-val')?.value?.trim() || '';
    state.workbenchPayloadMax = $('wb-payload-max')?.value?.trim() || '';

    const parseNumberArray = (raw) => {
      const trimmed = String(raw || '').trim();
      if (!trimmed) return null;
      const parsed = trimmed.startsWith('[')
        ? JSON.parse(trimmed)
        : trimmed.split(',').map((v) => Number(v.trim()));
      if (!Array.isArray(parsed) || !parsed.length || parsed.some((x) => !Number.isFinite(x))) {
        throw new Error('Vector must contain finite numbers.');
      }
      return parsed;
    };

    const buildPayloadFilter = () => {
      const attr = state.workbenchPayloadAttr;
      const op = state.workbenchPayloadOp;
      const val = state.workbenchPayloadVal;
      if (!op || !attr) return null;
      if (op === 'eq') {
        const num = Number(val);
        const typed = val !== '' && Number.isFinite(num) && /^-?\d+(\.\d+)?$/.test(val) ? num : val;
        return { Eq: { attribute: attr, value: typed } };
      }
      if (op === 'booleq') {
        return { BoolEq: { attribute: attr, value: val.toLowerCase() === 'true' } };
      }
      if (op === 'range') {
        const min = val !== '' ? Number(val) : null;
        const max = state.workbenchPayloadMax !== '' ? Number(state.workbenchPayloadMax) : null;
        return { Range: { attribute: attr, min, max } };
      }
      if (op === 'tag') {
        const tags = val.split(',').map((s) => s.trim()).filter(Boolean);
        return { TagContainsAny: { attribute: attr, tags } };
      }
      return null;
    };

    state.workbenchBusy = true;
    state.workbenchError = '';
    render();
    try {
      const payload_filter = buildPayloadFilter();
      if (state.workbenchMode === 'multivec') {
        state.workbenchMultiVecIndex = $('wb-multivec-index')?.value || '';
        state.workbenchMultiVec = $('wb-multivec-vectors')?.value?.trim() || '';
        const query_vectors = JSON.parse(state.workbenchMultiVec || '[]');
        state.workbenchResult = await api.multiVecSearchTable(
          tableName,
          {
            index_name: state.workbenchMultiVecIndex,
            query_vectors,
            payload_filter,
            top_k: state.workbenchTopK,
            explain: state.workbenchExplain,
          },
          state.session.csrf_token,
        );
      } else {
        state.workbenchDenseIndex = $('wb-dense-index')?.value || '';
        state.workbenchDenseVec = $('wb-dense-vector')?.value?.trim() || '';
        state.workbenchSparseIndex = $('wb-sparse-index')?.value || '';
        state.workbenchTextQuery = $('wb-text-query')?.value?.trim() || '';
        state.workbenchFusion = $('wb-fusion')?.value || 'rrf';
        const dense_vector = parseNumberArray(state.workbenchDenseVec);
        const fusion =
          state.workbenchFusion === 'weighted_linear'
            ? { WeightedLinear: { dense_weight: 0.7, sparse_weight: 0.3 } }
            : { Rrf: { k: 60 } };
        state.workbenchResult = await api.hybridSearchTable(
          tableName,
          {
            dense_index: state.workbenchDenseIndex || null,
            dense_vector,
            sparse_index: state.workbenchSparseIndex || null,
            text_query: state.workbenchTextQuery || null,
            fusion,
            payload_filter,
            top_k: state.workbenchTopK,
            explain: state.workbenchExplain,
          },
          state.session.csrf_token,
        );
      }
    } catch (err) {
      state.workbenchError = err?.message || 'Vector workbench query failed.';
    } finally {
      state.workbenchBusy = false;
      render();
    }
    return;
  }
  if (event.target.id === 'hook-upsert-form') {
    event.preventDefault();
    if (!state.session) return;
    const hook = {
      id: $('hook-id')?.value?.trim() || '',
      name: $('hook-name')?.value?.trim() || '',
      preset: $('hook-preset')?.value || 'webhook',
      url: $('hook-url')?.value?.trim() || '',
      enabled: true,
      dedup_window_secs: 60,
      filter: {
        event_types: [],
        min_severity: $('hook-severity')?.value || 'info',
        subjects: [],
      },
    };
    const secretVal = $('hook-secret')?.value || '';
    if (secretVal) hook.secret = secretVal;
    try {
      await api.upsertHook(hook, state.session.csrf_token);
      if ($('hook-secret')) $('hook-secret').value = '';
      await refreshOpsAndAutopilot();
      render();
      toast('Hook saved.');
    } catch {
      toast('Could not save hook.');
    }
    return;
  }
  if (event.target.id === 'autopilot-ask-form') {
    event.preventDefault();
    if (!state.session || state.autopilotBusy) return;
    const question = $('autopilot-question')?.value?.trim();
    if (!question) return;
    state.autopilotBusy = true;
    render();
    try {
      state.autopilotAnswer = await api.askAutopilot(question, state.session.csrf_token);
      await refreshOpsAndAutopilot();
    } catch {
      toast('Autopilot Q&A failed.');
    } finally {
      state.autopilotBusy = false;
      render();
    }
    return;
  }
  if (event.target.id === 'scim-token-form') {
    event.preventDefault();
    if (!state.session) return;
    const name = $('scim-token-name')?.value?.trim();
    if (!name) return;
    try {
      state.issuedScimToken = await api.createScimToken(name, state.session.csrf_token);
      state.directory = await api.getDirectory();
      render();
      toast('SCIM token created.');
    } catch {
      toast('Could not create SCIM token.');
    }
    return;
  }
  if (event.target.id === 'rbac-editor-form') {
    event.preventDefault();
    if (!state.session) return;
    const scopes = ($('rbac-scopes')?.value || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const defaultRole = $('rbac-default-role')?.value?.trim() || null;
    const policyCsv = $('rbac-csv')?.value || '';
    const settings = { scopes, default_role: defaultRole, policy_csv: policyCsv };
    state.rbacDraft = settings;
    try {
      await api.saveRbac(settings, state.session.csrf_token);
      state.rbacPolicy = await api.getRbac();
      state.rbacDraft = null;
      state.rbacFeedback = 'Policy saved and applied to all active sessions.';
      render();
      toast('RBAC policy saved.');
    } catch {
      state.rbacFeedback = 'Policy rejected. Check rule syntax, scopes, and role names.';
      render();
    }
    return;
  }
  if (event.target.id !== 'placement-form') return;
  event.preventDefault();
  if (!state.session || state.placementBusy || !state.snapshot?.management?.includes('plan_placement'))
    return;
  const preset = $('placement-preset')?.value || state.placementPreset || 'current';
  resetPlacement();
  let payload;
  if (preset === 'file') {
    const file = $('placement-file')?.files?.[0];
    if (!file || !file.size || file.size > 64 * 1024) {
      state.placementError = 'Choose an inventory JSON file no larger than 64 KiB.';
      render();
      return;
    }
    payload = file;
  } else {
    const snap = state.snapshot;
    const totalCap =
      (snap.devices || []).reduce((sum, d) => sum + (Number(d.capacity_bytes) || 0), 0) ||
      107374182400;
    const inventoryDoc =
      preset === 'current'
        ? {
            revision: 1,
            pools: [
              {
                pool: snap.volume?.id || '01000000000000000000000000000000',
                node: snap.runtime?.name || 'pool-node',
                capacity_bytes: totalCap,
                unavailable_bytes: Math.min(totalCap, Math.floor(totalCap * 0.1)),
                protocols: ['s3'],
              },
            ],
            units: [
              {
                id: { protocol: 's3', resource: 'sample-bucket', shard: 0 },
                bytes: 1073741824,
              },
            ],
            drain_nodes: [],
          }
        : {
            revision: 1,
            pools: [
              {
                pool: '01000000000000000000000000000000',
                node: 'node-a',
                capacity_bytes: 107374182400,
                unavailable_bytes: 10737418240,
                protocols: ['s3'],
              },
              {
                pool: '02000000000000000000000000000000',
                node: 'node-b',
                capacity_bytes: 107374182400,
                unavailable_bytes: 10737418240,
                protocols: ['s3'],
              },
              {
                pool: '03000000000000000000000000000000',
                node: 'node-c',
                capacity_bytes: 107374182400,
                unavailable_bytes: 10737418240,
                protocols: ['s3'],
              },
            ],
            units: [
              {
                id: { protocol: 's3', resource: 'example-bucket', shard: 0 },
                bytes: 1073741824,
              },
            ],
            drain_nodes: [],
          };
    payload = new Blob([JSON.stringify(inventoryDoc)], { type: 'application/json' });
  }
  const auth = state.authEpoch;
  state.placementBusy = true;
  render();
  try {
    const json = await api.previewPlacement(payload, state.session.csrf_token);
    if (auth !== state.authEpoch) return;
    state.placement = JSON.parse(json);
    state.placementJSON = json;
  } catch (error) {
    if (auth !== state.authEpoch) return;
    state.placementError =
      {
        400: 'Check the inventory JSON, Pool IDs and revision.',
        401: 'Sign in again to preview placement.',
        403: 'This session does not have permission to preview placement.',
        409: 'A management operation is active. Wait for it to finish, then try again.',
        429: 'No placement fits the capacity in this inventory.',
      }[error.status] || 'Placement preview could not be completed.';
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

function formatCapacityLabel(mib) {
  if (mib >= 1024 && mib % 1024 === 0) return `${mib / 1024} GiB`;
  if (mib >= 1024) return `${(mib / 1024).toFixed(1)} GiB`;
  return `${mib} MiB`;
}

function imageCapacity() {
  const field = $('operation-capacity');
  if (!field) return;
  if (['join', 'replace'].includes(state.operation)) {
    const index = Number($('operation-candidate').value);
    const status = state.snapshot.candidate_states?.[index];
    field.required = ['new_image_path', 'unverified_image'].includes(status);
    field.disabled = status === 'unverified_device';
    if (field.disabled) field.value = '';
    syncSelect(field);
    return;
  }
  if (state.operation !== 'grow') return;
  const device = state.snapshot.devices.find((d) => String(d.id) === $('operation-device').value);
  const image = device?.kind === 'image';
  field.disabled = !image;
  field.required = image;
  if (image) {
    const current = Math.ceil(
      Math.max(device.capacity_bytes, device.observed_capacity_bytes) / 1048576,
    );
    const choices = [
      ...new Set([
        current,
        current + 128,
        current + 512,
        current + 1024,
        current + 4096,
        current + 16384,
        current + 65536,
      ]),
    ];
    field.innerHTML = choices
      .map((mib) => `<option value="${mib}">${e(formatCapacityLabel(mib))}</option>`)
      .join('');
    field.value = String(choices[1] ?? current);
  } else {
    field.innerHTML = `<option value="">${e(t('op.size.auto'))}</option>`;
    field.value = '';
  }
  syncSelect(field);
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
    state.snapshot.jobs = [job, ...state.snapshot.jobs.filter((j) => j.id !== job.id)].slice(
      0,
      16,
    );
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
  const cfg = SEARCH_FILTERS[event.target.id];
  if (!cfg || (!cfg.immediate && event.isComposing)) return;
  state[cfg.key] = event.target.value;
  if (cfg.resetPage) state[cfg.resetPage] = 1;
  render();
});

$('view').addEventListener('change', (event) => {
  const filterCfg = SELECT_FILTERS[event.target.id];
  if (filterCfg) {
    state[filterCfg.key] = event.target.value;
    if (filterCfg.resetPage) state[filterCfg.resetPage] = 1;
    render();
    return;
  }
  if (event.target.id === 'wb-table') {
    state.workbenchTable = event.target.value;
    state.workbenchDenseIndex = '';
    state.workbenchSparseIndex = '';
    state.workbenchMultiVecIndex = '';
    state.workbenchPayloadAttr = '';
    render();
    return;
  }
  if (event.target.id === 'placement-preset') {
    state.placementPreset = event.target.value;
    if ($('placement-file-row')) $('placement-file-row').hidden = event.target.value !== 'file';
    return;
  }
  if (event.target.matches('[data-agent-action]')) {
    const opt = event.target.selectedOptions?.[0];
    const card = event.target.closest('.agent-card') || event.target.closest('.action-picker-wrap');
    const runBtn = card?.querySelector('[data-agent-run]');
    const hint = card?.querySelector('[data-agent-hint]');
    if (runBtn) runBtn.dataset.tooltip = opt?.dataset?.tooltip || '';
    if (hint) hint.textContent = opt?.dataset?.tooltip || '';
    return;
  }
  if (event.target.id === 'management-action-select') {
    const opt = event.target.selectedOptions?.[0];
    const runBtn = $('view').querySelector('[data-manage-run]');
    const hint = $('management-action-hint');
    if (runBtn) {
      runBtn.dataset.tooltip = opt?.dataset?.tooltip || '';
      runBtn.disabled = !opt || opt.disabled;
    }
    if (hint) hint.textContent = opt?.dataset?.tooltip || '';
    return;
  }
  if (event.target.id === 'reconnect-format') {
    const opt = event.target.selectedOptions?.[0];
    const runBtn = $('view').querySelector('[data-copy-pool-run]');
    if (runBtn) runBtn.dataset.tooltip = opt?.dataset?.tooltip || '';
  }
});

function copyPoolReconnect(format) {
  const id = state.snapshot?.volume.id;
  if (/^[0-9a-f]{32}$/i.test(id || '') && navigator.clipboard) {
    const value =
      format === 'helm' ? `storage:\n  expectedPoolId: "${id}"` : `expected_pool_id = "${id}"`;
    navigator.clipboard.writeText(value).then(
      () => toast('Reconnect setting copied.'),
      () => toast('Could not copy the reconnect setting.'),
    );
  } else toast('Could not copy the reconnect setting.');
}

function triggerClusterOp(action, target, extra, triggerEl) {
  if (!state.session || !action) return;
  const op = buildAdminOp(action, target, extra);
  if (triggerEl) triggerEl.disabled = true;
  api
    .previewAdminOp(op, state.session.csrf_token)
    .then((preview) => {
      state.pendingAdminOp = { op, preview };
      const expected = preview.expected_confirmation || '';
      $('admin-op-title').textContent = `${t('op.confirm')}: ${preview.action}`;
      $('admin-op-preview').innerHTML = previewSummary(preview);
      $('admin-op-expected').textContent = expected;
      $('admin-op-confirmation').innerHTML =
        `<option value="">${e(t('op.select_placeholder'))}</option>${expected ? `<option value="${e(expected)}">${e(expected)}</option>` : ''}`;
      $('admin-op-confirmation').value = '';
      $('admin-op-error').hidden = true;
      enhanceSelects($('admin-op-dialog'));
      syncSelect($('admin-op-confirmation'));
      $('admin-op-dialog').showModal();
    })
    .catch(() => {
      toast('Could not prepare operation preview.');
    })
    .finally(() => {
      if (triggerEl) triggerEl.disabled = false;
    });
}

function triggerManageOp(name, triggerEl) {
  if (!state.snapshot || !state.session || !name) return;
  if (!(state.snapshot.management || []).includes(name)) return;
  if (name === 'analyze') {
    if (triggerEl) triggerEl.disabled = true;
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
        if (triggerEl) triggerEl.disabled = false;
      });
    return;
  }
  state.operation = name;
  $('operation-title').textContent = t(
    `op.${name}`,
    {
      grow: 'Expand device',
      join: 'Add device',
      drain: 'Drain owner',
      handoff: 'Prepare handoff',
      restart: 'Restart owner',
      replace: 'Replace device',
      remove: 'Remove device',
    }[name],
  );
  $('operation-fields').innerHTML = operationFields(state.snapshot, name);
  const volId = state.snapshot.volume.id;
  $('operation-volume').textContent = volId;
  $('operation-confirmation').innerHTML =
    `<option value="">${e(t('op.select_placeholder'))}</option><option value="${e(volId)}">${e(volId)}</option>`;
  $('operation-confirmation').value = '';
  $('operation-confirmation').hidden = false;
  $('operation-confirm-label').hidden = false;
  $('operation-submit').hidden = false;
  $('operation-error').hidden = true;
  imageCapacity();
  enhanceSelects($('operation-dialog'));
  syncSelect($('operation-confirmation'));
  syncSelect($('operation-capacity'));
  $('operation-dialog').showModal();
}

function selectMasterRow(listAttr, detailAttr, stateKey, value, cast = (v) => v) {
  state[stateKey] = cast(value);
  const str = String(value);
  $('view')
    .querySelectorAll(`[${listAttr}]`)
    .forEach((row) => {
      const active = row.getAttribute(listAttr) === str;
      row.classList.toggle('is-selected', active);
      row.setAttribute('aria-pressed', String(active));
    });
  $('view')
    .querySelectorAll(`[${detailAttr}]`)
    .forEach((pane) => {
      pane.hidden = pane.getAttribute(detailAttr) !== str;
    });
}

$('view').addEventListener('click', (event) => {
  for (const { listAttr, detailAttr, stateKey, cast } of MASTER_SELECTORS) {
    const row = event.target.closest(`[${listAttr}]`);
    if (row) {
      if (stateKey === 'selectedNode') state.nodeDiskPage = 1;
      selectMasterRow(listAttr, detailAttr, stateKey, row.getAttribute(listAttr), cast);
      return;
    }
  }
  const wbModeBtn = event.target.closest('[data-wb-mode]');
  if (wbModeBtn) {
    state.workbenchMode = wbModeBtn.dataset.wbMode === 'multivec' ? 'multivec' : 'hybrid';
    state.workbenchError = '';
    render();
    return;
  }
  const telWin = event.target.closest('[data-telemetry-window]');
  if (telWin && state.session) {
    state.telemetryWindow = telWin.dataset.telemetryWindow || '1m';
    api
      .getOpsTelemetry(state.telemetryWindow)
      .then((res) => {
        state.opsTelemetry = res;
        render();
      })
      .catch(() => toast('Could not load telemetry window.'));
    return;
  }
  if (event.target.closest('[data-events-stream-toggle]')) {
    toggleEventStream();
    return;
  }
  const hookTestBtn = event.target.closest('[data-hook-test]');
  if (hookTestBtn && state.session) {
    api
      .testHook({ hook_id: hookTestBtn.dataset.hookTest }, state.session.csrf_token)
      .then(async (res) => {
        await refreshOpsAndAutopilot();
        render();
        toast(res.ok ? 'Test hook delivered.' : 'Test hook failed (queued in DLQ if applicable).');
      })
      .catch(() => toast('Test hook failed.'));
    return;
  }
  const hookDeleteBtn = event.target.closest('[data-hook-delete]');
  if (hookDeleteBtn && state.session) {
    api
      .deleteHook(hookDeleteBtn.dataset.hookDelete, state.session.csrf_token)
      .then(async () => {
        await refreshOpsAndAutopilot();
        render();
        toast('Hook deleted.');
      })
      .catch(() => toast('Could not delete hook.'));
    return;
  }
  const dlqReplayBtn = event.target.closest('[data-hook-dlq-replay]');
  if (dlqReplayBtn && state.session) {
    api
      .replayHookDlq(dlqReplayBtn.dataset.hookDlqReplay, state.session.csrf_token)
      .then(async () => {
        await refreshOpsAndAutopilot();
        render();
        toast('DLQ entry replayed.');
      })
      .catch(() => toast('DLQ replay failed.'));
    return;
  }
  const approveBtn = event.target.closest('[data-autopilot-approve]');
  if (approveBtn && state.session) {
    api
      .approveAutopilotCard(approveBtn.dataset.autopilotApprove, state.session.csrf_token)
      .then(async () => {
        await refreshOpsAndAutopilot();
        render();
        toast('Tier-2 action approved and executed.');
      })
      .catch(() => toast('Approval failed.'));
    return;
  }
  const rejectBtn = event.target.closest('[data-autopilot-reject]');
  if (rejectBtn && state.session) {
    api
      .rejectAutopilotCard(
        rejectBtn.dataset.autopilotReject,
        'Rejected by console operator',
        state.session.csrf_token,
      )
      .then(async () => {
        await refreshOpsAndAutopilot();
        render();
        toast('Tier-2 action rejected.');
      })
      .catch(() => toast('Rejection failed.'));
    return;
  }
  const copyTextBtn = event.target.closest('[data-copy-text]');
  if (copyTextBtn) {
    const val = copyTextBtn.dataset.copyText || '';
    navigator.clipboard?.writeText(location.origin + val).then(
      () => toast('Endpoint URL copied.'),
      () => toast('Could not copy URL.'),
    );
    return;
  }
  const scimRevoke = event.target.closest('[data-scim-token-revoke]');
  if (scimRevoke && state.session) {
    api
      .revokeScimToken(scimRevoke.dataset.scimTokenRevoke, state.session.csrf_token)
      .then(() => api.getDirectory())
      .then((dir) => {
        state.directory = dir;
        render();
        toast('SCIM token revoked.');
      })
      .catch(() => toast('Could not revoke token.'));
    return;
  }
  const scimToggle = event.target.closest('[data-scim-user-toggle]');
  if (scimToggle && state.session) {
    const active = scimToggle.dataset.scimNext === 'true';
    api
      .setScimUserActive(scimToggle.dataset.scimUserToggle, active, state.session.csrf_token)
      .then(() => api.getDirectory())
      .then((dir) => {
        state.directory = dir;
        render();
        toast(active ? 'User activated.' : 'User suspended.');
      })
      .catch(() => toast('Could not update user status.'));
    return;
  }
  const rbacPreset = event.target.closest('[data-rbac-preset]');
  if (rbacPreset) {
    const snippets = {
      'bucket-viewer':
        'g, groups:storage-readers, role:viewer\np, role:viewer, buckets, get, documents, allow\np, role:viewer, objects, get, documents/team-a/*, allow\np, role:viewer, objects, get, documents/team-a/private/*, deny',
      'share-editor':
        'g, groups:share-editors, role:editor\np, role:editor, shares, get, dataset-*, allow\np, role:editor, files, *, dataset-*/*, allow',
      'readonly-admin':
        'g, groups:auditors, role:auditor\np, role:auditor, admin, access, *, allow\np, role:auditor, system, get, status, allow\np, role:auditor, devices, get, *, allow',
    };
    const add = snippets[rbacPreset.dataset.rbacPreset];
    if (add && $('rbac-csv')) {
      const current = $('rbac-csv').value.trim();
      const nextCsv = current ? `${current}\n${add}` : add;
      $('rbac-csv').value = nextCsv;
      state.rbacDraft = {
        scopes: ($('rbac-scopes')?.value || 'groups')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        default_role: $('rbac-default-role')?.value?.trim() || null,
        policy_csv: nextCsv,
      };
    }
    return;
  }
  if (event.target.closest('[data-download-placement]')) {
    if (state.placementJSON && state.snapshot?.management?.includes('plan_placement'))
      downloadJSON(state.placementJSON, 'gamja-placement-plan.json');
    return;
  }
  if (event.target.closest('[data-placement-example]')) {
    if (state.snapshot?.management?.includes('plan_placement')) {
      downloadJSON(
        JSON.stringify(
          {
            revision: 1,
            pools: [
              {
                pool: '01000000000000000000000000000000',
                node: 'example-node',
                capacity_bytes: 107374182400,
                unavailable_bytes: 10737418240,
                protocols: ['s3'],
              },
            ],
            units: [
              { id: { protocol: 's3', resource: 'example-bucket', shard: 0 }, bytes: 1073741824 },
            ],
            drain_nodes: [],
          },
          null,
          2,
        ),
        'gamja-inventory-example.json',
      );
    }
    return;
  }
  const copyPoolRun = event.target.closest('button[data-copy-pool-run]');
  if (copyPoolRun) {
    copyPoolReconnect($('reconnect-format')?.value || 'helm');
    return;
  }
  const copyPool = event.target.closest('button[data-copy-pool]');
  if (copyPool) {
    copyPoolReconnect(copyPool.dataset.copyPool);
    return;
  }
  const paging = event.target.closest('[data-page-scope]');
  if (paging && !paging.disabled) {
    const key = PAGE_SCOPES[paging.dataset.pageScope];
    const pageNum = Number(paging.dataset.page);
    if (key && Number.isSafeInteger(pageNum) && pageNum > 0) {
      state[key] = pageNum;
      render();
    }
    return;
  }
  const agentRun = event.target.closest('button[data-agent-run]');
  if (agentRun && state.session) {
    const card = agentRun.closest('.agent-card') || agentRun.closest('.action-picker-wrap');
    const select = card?.querySelector('[data-agent-action]');
    const opt = select?.selectedOptions?.[0];
    if (opt?.value) {
      triggerClusterOp(
        opt.value,
        select.dataset.target || agentRun.dataset.target || '',
        {
          group: opt.dataset.group,
          expected_term: opt.dataset.expectedTerm,
          new_term: opt.dataset.newTerm,
          min_required_order: opt.dataset.minOrder,
        },
        agentRun,
      );
    }
    return;
  }
  const clusterOp = event.target.closest('button[data-cluster-op]');
  if (clusterOp && state.session) {
    triggerClusterOp(
      clusterOp.dataset.clusterOp,
      clusterOp.dataset.target || '',
      {
        group: clusterOp.dataset.group,
        expected_term: clusterOp.dataset.expectedTerm,
        new_term: clusterOp.dataset.newTerm,
        min_required_order: clusterOp.dataset.minOrder,
        token_id: clusterOp.dataset.tokenId,
        role: clusterOp.dataset.role,
        table: clusterOp.dataset.table,
        partition_id: clusterOp.dataset.partitionId,
        index_name: clusterOp.dataset.indexName,
        expected_epoch: clusterOp.dataset.expectedEpoch,
      },
      clusterOp,
    );
    return;
  }
  const manageRun = event.target.closest('button[data-manage-run]');
  if (manageRun && state.snapshot && state.session) {
    const opt = $('management-action-select')?.selectedOptions?.[0];
    if (opt && !opt.disabled) triggerManageOp(opt.value, manageRun);
    return;
  }
  const manage = event.target.closest('button[data-manage]');
  if (manage && state.snapshot && state.session) {
    triggerManageOp(manage.dataset.manage, manage);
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

applyStaticI18n();
enhanceSelects(document);
document.querySelectorAll('[data-lang-select]').forEach((sel) => syncSelect(sel));
await connect();
setInterval(() => {
  if (!document.hidden && state.snapshot)
    $('last-updated').textContent =
      `${state.offline ? 'Last sample · ' : ''}${age(state.snapshot.captured_at_ms)}`;
}, 1000);

installTooltips();
