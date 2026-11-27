import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { bytes, number, percent, escapeHtml } from '../ui/app/format.mjs';
import { ioChart } from '../ui/app/charts.mjs';
import { overview } from '../ui/app/views/overview.mjs';
import { volumes, deviceDetails } from '../ui/app/views/volumes.mjs';
import { activity } from '../ui/app/views/activity.mjs';
import { access } from '../ui/app/views/access.mjs';
import { routeName, stateView } from '../ui/app/views/states.mjs';
import { management, operationFields, analysis, inventory, operations } from '../ui/app/views/management.mjs';
const snapshot = JSON.parse(
  await readFile(new URL('../examples/fixtures/overview.json', import.meta.url), 'utf8'),
);
test('missing measurements remain distinct from measured zero', () => {
  assert.equal(number(null), '—');
  assert.equal(number(0), '0');
  assert.equal(bytes(null).value, '—');
  assert.equal(bytes(1024).unit, 'KiB');
  assert.equal(bytes(1000000, true).unit, 'MB');
  assert.equal(percent(10, 0), 0);
  assert.equal(percent(120, 100), 100);
});
test('quick open searches across names and groups with a bounded result list', async () => {
  const { matchingCommands } = await import('../ui/app/controls/quick-open.mjs');
  const commands = [
    { label: 'Archive', group: 'Bucket' },
    { label: 'Archive', group: 'File share' },
    ...Array.from({ length: 20 }, (_, i) => ({ label: `Bucket ${i}`, group: 'Bucket' })),
  ];
  assert.deepEqual(matchingCommands(commands, ' SHARE archive '), [commands[1]]);
  assert.deepEqual(matchingCommands(commands, 'missing'), []);
  assert.equal(matchingCommands(commands, '').length, 12);
});
test('ancestor links preserve S3 prefix delimiters and escaped file paths', async () => {
  const { breadcrumbs } = await import('../ui/app/user/views.mjs');
  const { fileBreadcrumbs } = await import('../ui/app/user/files/views.mjs');
  const html = breadcrumbs('archive', 'photos//raw/<new>/');
  assert(html.includes('?prefix=photos%2F%2Fraw%2F'));
  assert(html.includes('aria-current="page">&lt;new&gt;'));
  const files = fileBreadcrumbs({ id: 'work', name: 'Shared work' }, 'Team docs/2026/November');
  assert(files.includes('#/files/work?path=Team%20docs%2F2026'));
  assert(files.includes('aria-current="page">November'));
});
test('operation search and status filter apply before pagination', () => {
  const data = structuredClone(snapshot);
  data.jobs = [
    { id: 1, name: 'Drain', state: 'complete', detail: 'Device 2', progress: null },
    { id: 2, name: 'Replace', state: 'failed', detail: 'Device 2', progress: null },
    { id: 3, name: 'Restart', state: 'failed', detail: 'Device 3', progress: null },
  ];
  const result = activity(data, { operationPage: 7, operationQuery: 'DEVICE 2', operationState: 'failed' });
  assert(result.includes('#2 · Replace'));
  assert(!result.includes('#1 · Drain'));
  assert(!result.includes('#3 · Restart'));
  assert(activity(data, { operationState: 'running' }).includes('No matching operations'));
});
test('the guide exposes only scoped protocol commands and has a labeled dialog', async () => {
  const { guideResources } = await import('../ui/app/user/guide.mjs');
  const { s3ConnectCommand } = await import('../ui/app/user/views.mjs');
  const { nfsMountCommand, webdavAddress, webdavConnectCommand } = await import('../ui/app/user/files/views.mjs');
  const { registryConnectCommands } = await import('../ui/app/user/registry/views.mjs');
  const html = await readFile(new URL('../ui/index.html', import.meta.url), 'utf8');
  const header = html.match(/<header class="user-header">[\s\S]*?<\/header>/)?.[0];
  assert.match(header, /id="user-guide-open"[^>]*aria-haspopup="dialog"[^>]*aria-controls="user-guide"/);
  const guide = html.match(/<dialog id="user-guide"[\s\S]*?<\/dialog>/)?.[0];
  assert.match(guide, /aria-labelledby="user-guide-title"/);
  assert.match(guide, /<form method="dialog">/);
  assert.match(guide, /id="user-guide-status" role="status"/);
  const share = { id: 'team & docs', host: '2001:db8::20', port: 32049, export_path: '/team', read_only: true };
  const files = { shares: [share], webdav_endpoint: 'https://files.example.com/dav/', webdav_shares: [] };
  const catalog = { buckets: ['team-backup'], endpoint: 'https://s3.example.com' };
  const denied = guideResources(catalog, files, { configured: true, items: [], can_connect: false });
  assert.equal(denied.s3[0].id, 'team-backup');
  assert.deepEqual(denied.nfs, [share]);
  assert.deepEqual(denied.webdav, []);
  assert.equal(denied.registry, false);
  files.webdav_shares = [share.id];
  assert.deepEqual(guideResources(catalog, files, null).webdav, [share]);
  assert.match(s3ConnectCommand(catalog.endpoint, 'team-backup'), /'https:\/\/s3.example.com' s3 ls 's3:\/\/team-backup\/'/);
  assert.match(nfsMountCommand(share), /port=32049,ro '\[2001:db8::20\]:\/team'/);
  assert.match(webdavConnectCommand(webdavAddress(share, files.webdav_endpoint)), /--user oidc.*team%20%26%20docs\//);
  const registry = { endpoint: 'https://registry.example.com:5443', can_pull: false, can_push: true, push_aliases: ['writer'] };
  const commands = registryConnectCommands(registry, 'team/app');
  assert.deepEqual(commands.map(({ title }) => title), ['Push']);
  assert.match(commands[0].value, /docker login 'registry.example.com:5443' --username 'writer'/);
});
test('device values are escaped rather than injected into markup', () => {
  const s = structuredClone(snapshot);
  s.devices[0].uuid = '<img src=x onerror=alert(1)>';
  const html = deviceDetails(s.devices[0]);
  assert(!html.includes('<img'));
  assert(html.includes('&lt;img'));
  assert.equal(escapeHtml('"&<>'), '&quot;&amp;&lt;&gt;');
});
test('absent IOPS do not generate fabricated chart lines', () => {
  const history = snapshot.history.map((p) => ({ ...p, read_iops: null, write_iops: null }));
  assert(!ioChart(history).includes('<path'));
  assert(ioChart(history).includes('No operation measurements yet'));
});
test('all views render without performing I/O or assuming unavailable metrics', () => {
  for (const render of [overview, volumes, activity, access])
    assert(
      render(snapshot, { authStatus: { oidc_configured: true, local_admin_initialized: true } })
        .length > 100,
    );
  const s = structuredClone(snapshot);
  for (const key of Object.keys(s.performance)) s.performance[key] = null;
  s.memory.rss_bytes = null;
  s.devices = [];
  s.jobs = [];
  s.services = [];
  s.history = [];
  assert(overview(s).includes('Not instrumented'));
  assert(activity(s).includes('No operations in this process'));
  assert(volumes(s).includes('No matching devices'));
});

test('product UI is English-only and has no marketing taglines', async () => {
  async function inspect(directory) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const path = new URL(entry.name + (entry.isDirectory() ? '/' : ''), directory);
      if (entry.isDirectory()) await inspect(path);
      else {
        const source = await readFile(path, 'utf8');
        if (entry.name !== 'i18n.mjs') {
          assert(!/[\uac00-\ud7af]/.test(source), `${path.pathname}: unexpected Korean UI text`);
        }
        assert(
          !/BUILT FOR WHAT MATTERS|EMBEDDED BY DESIGN|YOUR STORAGE, AT A GLANCE|STORAGE, WITH CLARITY/i.test(
            source,
          ),
          `${path.pathname}: marketing copy`,
        );
        if (/\.(html|mjs)$/.test(entry.name))
          assert(
            !/Storage Console|STORAGE CONSOLE|System access|CONSOLE \/|GAMJA \/|Gamja Console/.test(
              source,
            ),
            `${path.pathname}: decorative UI copy`,
          );
      }
    }
  }
  await inspect(new URL('../ui/', import.meta.url));
});

test('system states distinguish startup, telemetry failure and unknown routes', () => {
  assert.equal(routeName(''), 'overview');
  assert.equal(routeName('#/volumes?search=1'), 'volumes');
  assert.equal(routeName('#/missing'), 'missing');
  const loading = stateView('connecting', { session: true, full: true });
  assert(loading.includes('Checking your session.'));
  assert(loading.includes('role="status"'));
  assert(!loading.includes('data-retry'));
  assert(stateView('connecting').includes('Waiting for telemetry.'));
  const offline = stateView('offline', { session: true, full: true });
  assert(offline.includes('Connection unavailable'));
  assert(offline.includes('data-retry="session"'));
  assert(!offline.includes('is-connecting'));
  assert(stateView('offline').includes('data-retry="telemetry"'));
  const missing = stateView('not-found');
  assert(missing.includes('Page not found'));
  assert(missing.includes('href="/console/#/overview"'));
  assert(!missing.includes('data-retry'));
});

test('management reflects capabilities and never injects configured paths', () => {
  const s = structuredClone(snapshot);
  s.management = [];
  assert.equal(management(s), '');
  s.management = ['join', 'grow'];
  s.jobs = [];
  s.candidates = ['<script>alert(1)</script>'];
  assert(management(s).includes('Add device'));
  assert(!operationFields(s, 'join').includes('<script>'));
  assert(operationFields(s, 'join').includes('&lt;script&gt;'));
  s.devices[0].path = s.candidates[0];
  assert.match(management(s), /data-manage="join" disabled/);
  const candidateSelect = operationFields(s, 'join').match(/<select id="operation-candidate"[\s\S]*?<\/select>/)?.[0] || '';
  assert(!candidateSelect.includes('<option'));
  assert.equal(analysis(s), '');
  s.management.push('analyze');
  assert(analysis(s).includes('Run Analyze capacity'));
  assert(access(s, { authStatus: null }).includes('Unknown'));
});

test('discovery keeps unapproved and occupied devices out of operation targets', () => {
  const s = structuredClone(snapshot);
  s.candidates = ['/dev/foreign', '/dev/occupied', '/dev/approved', '/dev/pending'];
  s.candidate_states = ['foreign_pool', 'nonblank', 'unverified_device', 'pending_transfer'];
  s.unapproved_devices = ['/dev/<unapproved>'];
  const html = inventory(s);
  assert(html.includes('Belongs to another Pool'));
  assert(html.includes('/dev/&lt;unapproved&gt;'));
  assert.match(operationFields(s, 'join'), /<option value="2">\/dev\/approved<\/option>/);
  assert.doesNotMatch(operationFields(s, 'join'), /foreign|occupied|pending|unapproved/);
  assert.match(operationFields(s, 'replace'), /<option value="3">\/dev\/pending<\/option>/);
});

test('operations presents only allowed actions and escapes the placement report', () => {
  const s = structuredClone(snapshot);
  s.management = ['drain', 'plan_placement'];
  const rendered = operations(s, {
    placement: { changes: [
      { id: { protocol: 's3', resource: '<unsafe>', shard: 2 }, bytes: 4096,
        source: null, target: { pool: 'destination' }, target_node: 'node-b' },
    ] },
  });
  assert(rendered.includes('data-manage="drain"'));
  assert(!rendered.includes('data-manage="join"'));
  assert(rendered.includes('data-copy-pool="helm"'));
  assert(rendered.includes('data-download-placement'));
  assert(rendered.includes('&lt;unsafe&gt;'));
  assert(!rendered.includes('<unsafe>'));
  s.management = [];
  assert(!operations(s).includes('placement-form'));
});

test('a short history never stretches to fill a six-hour axis', () => {
  const points = [0, 60000].map((at_ms) => ({ at_ms, read_iops: 1, write_iops: 0 }));
  const chart = ioChart(points, 360, 21600000);
  assert(chart.includes('L44.0,'));
  assert(!chart.includes('L748.0,'));
});

test('same-address navigation defaults to buckets and gates every admin route', async () => {
  const { navigation } = await import('../ui/app/user/navigation.mjs');
  assert.deepEqual(navigation('', true), { mode: 'user', page: 'buckets', denied: false });
  assert.equal(navigation('#/account', true).mode, 'user');
  assert.equal(navigation('#/admin/volumes', true).mode, 'admin');
  assert.equal(navigation('#/admin/volumes', false).mode, 'user');
  assert.equal(navigation('#/admin/volumes', 'true').denied, true);
  assert.equal(navigation('#/overview', false).denied, true);
});
test('user views escape object names and identify displayed-page totals', async () => {
  const user = await import('../ui/app/user/views.mjs');
  const html = user.objects(
    { objects: [{ key: '<img src=x onerror=alert(1)>', size: 4, modified_unix_seconds: null }] },
    '<script>',
  );
  assert(!html.includes('<img'));
  assert(!html.includes('<script>'));
  assert(html.includes('Objects'));
  assert(html.includes('1 shown'));
  assert(html.includes('4 B'));
  assert(
    !user
      .account({ principal: '<img>', is_admin: false, role: 'reader', expires_at: 1700000000 })
      .includes('<img>'),
  );
});
test('Admin console button requires the current server-reported boolean permission', async () => {
  const { createPortal } = await import('../ui/app/user/main.mjs');
  const original = globalThis.document;
  const elements = new Map();
  globalThis.document = {
    addEventListener() {},
    getElementById(id) {
      if (!elements.has(id))
        elements.set(id, {
          addEventListener() {},
          setAttribute() {},
          close() {},
          reset() {},
          insertAdjacentHTML(_where, html) {
            this.innerHTML += html;
          },
          replaceChildren() {},
          textContent: '',
          innerHTML: '',
          value: '',
          hidden: false,
        });
      return elements.get(id);
    },
  };
  try {
    const portal = createPortal({ onSession() {}, onExpired() {}, onLogout() {} });
    portal.setSession({ principal: 'reader', is_admin: false });
    assert.equal(elements.get('user-admin').hidden, true);
    portal.setSession({ principal: 'admin', is_admin: true });
    assert.equal(elements.get('user-admin').hidden, false);
    portal.setSession({ principal: 'reader', is_admin: 'true' });
    assert.equal(elements.get('user-admin').hidden, true);
  } finally {
    globalThis.document = original;
  }
});

test('bucket navigation opens an explicit bucket and preserves encoded prefixes', async () => {
  const { navigation, catalogRoute, bucketPath } = await import('../ui/app/user/navigation.mjs');
  assert.equal(navigation('#/files', false).page, 'files');
  assert.deepEqual(catalogRoute('buckets'), { kind: 'buckets' });
  assert.deepEqual(catalogRoute('buckets/data?prefix=team%2Fa%26b%2F'), {
    kind: 'objects',
    bucket: 'data',
    prefix: 'team/a&b/',
  });
  assert.equal(bucketPath('data', 'team/a&b/'), '#/buckets/data?prefix=team%2Fa%26b%2F');
  assert.equal(catalogRoute('buckets/%3Cscript%3E').kind, 'missing');
  assert.equal(catalogRoute('buckets/%invalid').kind, 'missing');
  const { buckets, breadcrumbs } = await import('../ui/app/user/views.mjs');
  const list = buckets(['data', 'archive'], 'data');
  assert(list.includes('href="#/buckets/data"'));
  assert(!list.includes('#/buckets/archive'));
  assert(!buckets(['<img>']).includes('<img>'));
  assert(breadcrumbs('data').includes('href="#/buckets"'));
  assert(!list.includes('Region') && !list.includes('Created'));
});

test('bucket landing never loads objects until a bucket is selected and denied links keep the session', async () => {
  const { createPortal } = await import('../ui/app/user/main.mjs');
  const originalDocument = globalThis.document,
    originalFetch = globalThis.fetch;
  const elements = new Map(),
    requests = [];
  const session = {
    principal: 'reader',
    is_admin: false,
    csrf_token: 'same-session',
    role: 'viewer',
    expires_at: 2000000000,
  };
  let expired = 0;
  globalThis.document = {
    hidden: false,
    addEventListener() {},
    getElementById(id) {
      if (!elements.has(id))
        elements.set(id, {
          addEventListener() {},
          setAttribute() {},
          close() {},
          reset() {},
          insertAdjacentHTML(_where, html) {
            this.innerHTML += html;
          },
          replaceChildren() {
            this.innerHTML = '';
          },
          textContent: '',
          innerHTML: '',
          value: '',
          hidden: false,
        });
      return elements.get(id);
    },
  };
  globalThis.fetch = async (url, options) => {
    if (url === '/console/api/user/containers') return new Response('{}', { status: 404 });
    requests.push({ url, method: options.method || 'GET' });
    if (url === '/auth/session') return new Response(JSON.stringify(session));
    if (url === '/console/api/user/catalog' && options.method !== 'POST')
      return new Response(JSON.stringify({ buckets: ['data'] }));
    if (url === '/console/api/user/catalog')
      return new Response(
        JSON.stringify({
          objects: [{ key: 'docs/readme.txt', size: 27, modified_unix_seconds: null }],
          next_cursor: null,
        }),
      );
    throw Error(`unexpected request ${url}`);
  };
  let portal;
  try {
    portal = createPortal({
      onSession() {},
      onExpired() {
        expired++;
      },
      onLogout() {},
    });
    await portal.show('buckets', session);
    assert.equal(elements.get('user-title').textContent, 'Buckets');
    assert(elements.get('user-content').innerHTML.includes('#/buckets/data'));
    assert(!requests.some((r) => r.method === 'POST'));
    await portal.show('buckets/data', session);
    assert.equal(elements.get('user-title').textContent, 'data');
    assert(elements.get('user-content').innerHTML.includes('docs/readme.txt'));
    assert.equal(requests.filter((r) => r.method === 'POST').length, 1);
    await portal.show('buckets/private', session);
    assert(elements.get('user-content').innerHTML.includes('Access denied'));
    assert(!elements.get('user-content').innerHTML.includes('docs/readme.txt'));
    assert.equal(requests.filter((r) => r.method === 'POST').length, 1);
    assert.equal(expired, 0);
  } finally {
    portal?.stop(true);
    globalThis.document = originalDocument;
    globalThis.fetch = originalFetch;
  }
});

test('list pages are bounded, clamp after filtering and preserve every row exactly once', async () => {
  const { pageWindow, pageTokens, pagination } = await import('../ui/app/controls/pagination.mjs');
  assert.deepEqual(pageWindow(41, 3), { page: 3, pages: 3, start: 40, end: 41, total: 41 });
  assert.equal(pageWindow(2, 99).page, 1);
  assert.equal(pageWindow(100, -1).page, 1);
  assert.equal(pageWindow(100, NaN).page, 1);
  assert.deepEqual(pageTokens(1, 1), [1]);
  assert.deepEqual(pageTokens(1, 6), [1, 2, '…', 5, 6]);
  assert.deepEqual(pageTokens(5, 10), [1, '…', 4, 5, 6, '…', 10]);
  const singlePager = pagination('Buckets', pageWindow(20, 1));
  assert(singlePager.includes('data-pagination="Buckets"'));
  assert(singlePager.includes('1–20 / 20'));
  assert(singlePager.includes('Page 1 of 1'));
  const { buckets, objects } = await import('../ui/app/user/views.mjs');
  const names = Array.from({ length: 41 }, (_, i) => `bucket-${String(i).padStart(2, '0')}`);
  const seen = [];
  for (let page = 1; page <= 3; page++) {
    const html = buckets(names, '', page);
    seen.push(...[...html.matchAll(/href="#\/buckets\/(bucket-\d+)"/g)].map((m) => m[1]));
    assert(html.includes(`Page ${page} of 3`));
    assert(html.includes('class="navigation-cell"><a class="listing-link"'));
  }
  assert.deepEqual(seen, names);
  const filteredSingle = buckets(names, 'bucket-40', 99);
  assert(filteredSingle.includes('paged-surface'));
  assert(filteredSingle.includes('Page 1 of 1'));
  const emptyBuckets = buckets([], '', 1);
  assert(emptyBuckets.includes('paged-surface'));
  assert(emptyBuckets.includes('data-pagination="Buckets"'));
  const folders = objects(
    { objects: [], prefixes: ['docs/team/'], next_cursor: null },
    'docs/',
    'data',
  );
  assert(folders.includes('colspan="4" class="navigation-cell"><a class="listing-link"'));
  assert(folders.includes('href="#/buckets/data?prefix=docs%2Fteam%2F"'));
  assert(folders.includes('team/'));
  const devices = structuredClone(snapshot);
  devices.devices = Array.from({ length: 21 }, (_, id) => ({ ...snapshot.devices[0], id }));
  const page2 = volumes(devices, { devicePage: 2 });
  assert(page2.includes('data-device="10"'));
  assert(!page2.includes('data-device="0"'));
  devices.jobs = Array.from({ length: 11 }, (_, id) => ({
    id,
    name: `job-${id}`,
    detail: '',
    state: 'complete',
    progress: null,
  }));
  const jobs2 = activity(devices, { operationPage: 2 });
  assert(jobs2.includes('job-5'));
  assert(!jobs2.includes('job-0'));
  assert(jobs2.includes('Page 2 of 3'));
});

test('file shares use their own backend and expose actual directory actions', async () => {
  const { createPortal } = await import('../ui/app/user/main.mjs');
  const originalDocument = globalThis.document,
    originalFetch = globalThis.fetch;
  const elements = new Map(),
    requests = [];
  const session = { principal: 'user', csrf_token: 'csrf', is_admin: false, role: 'files' };
  globalThis.document = {
    hidden: false,
    addEventListener() {},
    getElementById(id) {
      if (!elements.has(id))
        elements.set(id, {
          listeners: {},
          addEventListener(name, fn) {
            this.listeners[name] = fn;
          },
          setAttribute() {},
          close() {},
          reset() {},
          insertAdjacentHTML(_where, html) {
            this.innerHTML += html;
          },
          replaceChildren() {
            this.innerHTML = '';
          },
          focus() {},
          close() {
            this.open = false;
          },
          reset() {},
          insertAdjacentHTML(_where, html) {
            this.innerHTML += html;
          },
          showModal() {
            this.open = true;
          },
          textContent: '',
          innerHTML: '',
          value: '',
          hidden: false,
        });
      return elements.get(id);
    },
  };
  globalThis.fetch = async (url, options) => {
    if (url === '/console/api/user/containers') return new Response('{}', { status: 404 });
    requests.push({ url, options });
    if (url === '/auth/session') return new Response(JSON.stringify(session));
    if (url === '/console/api/user/files/shares')
      return new Response(
        JSON.stringify({
          shares: [
            {
              id: 'dataset-7',
              name: 'Team files',
              host: 'nfs.example',
              port: 2049,
              read_only: false,
            },
          ],
          max_upload_bytes: 1000000,
        }),
      );
    if (url === '/console/api/user/files/list')
      return new Response(
        JSON.stringify({
          entries: [
            {
              name: 'empty',
              kind: 'directory',
              version: '1',
              size: 0,
              can_delete: true,
              can_move: true,
            },
          ],
          next_cursor: null,
          can_upload: true,
          can_mkdir: true,
          read_only: false,
        }),
      );
    if (url === '/console/api/user/files/mkdir') return new Response('{}');
    throw Error(`unexpected backend ${url}`);
  };
  let portal;
  try {
    portal = createPortal({
      onSession() {},
      onExpired() {
        throw Error('unexpected logout');
      },
      onLogout() {},
    });
    await portal.show('files', session);
    assert.equal(elements.get('user-title').textContent, 'File shares');
    assert(elements.get('user-content').innerHTML.includes('#/files/dataset-7'));
    assert(!requests.some((r) => r.url.includes('catalog')));
    await portal.show('files/dataset-7?path=docs', session);
    assert(elements.get('user-content').innerHTML.includes('Connect via NFS'));
    assert(elements.get('user-content').innerHTML.includes('docs%2Fempty'));
    assert.equal(elements.get('user-upload').hidden, false);
    assert.equal(elements.get('user-new-folder').hidden, false);
    elements.get('user-new-folder').listeners.click();
    elements.get('file-name').value = 'created';
    await elements.get('file-form').listeners.submit({ preventDefault() {} });
    const mkdir = requests.find((r) => r.url.endsWith('/mkdir'));
    assert.deepEqual(JSON.parse(mkdir.options.body), { share: 'dataset-7', path: 'docs/created' });
    assert.equal(mkdir.options.headers['X-CSRF-Token'], 'csrf');
    assert.equal(elements.get('file-dialog').open, false);
    const lists = requests.filter((r) => r.url.endsWith('/list')).length;
    await portal.show('files/private', session);
    assert(elements.get('user-content').innerHTML.includes('Access denied'));
    assert.equal(requests.filter((r) => r.url.endsWith('/list')).length, lists);
  } finally {
    portal?.stop(true);
    globalThis.document = originalDocument;
    globalThis.fetch = originalFetch;
  }
});

test('file actions escape names and uploads select the correct storage domain', async () => {
  const { directory, connection } = await import('../ui/app/user/files/views.mjs');
  const html = directory(
    {
      entries: [{ name: '<img>', kind: 'directory', version: '1', can_delete: true }],
      read_only: false,
    },
    { id: 'dataset-7' },
    'docs',
  );
  assert(!html.includes('<img>'));
  assert(html.includes('data-item-op="delete"'));
  assert(connection({ id: 'dataset-7', host: 'nfs.example', port: 32049 }).includes('port=32049'));
  const api = await import('../ui/app/api.mjs');
  const previous = globalThis.XMLHttpRequest;
  let request,
    sends = 0;
  globalThis.XMLHttpRequest = class {
    constructor() {
      request = this;
      this.upload = {};
      this.headers = {};
      this.status = 201;
      this.response = { version: 'new' };
    }
    open(method, url) {
      this.method = method;
      this.url = url;
    }
    setRequestHeader(name, value) {
      this.headers[name] = value;
    }
    send(file) {
      sends++;
      this.upload.onprogress({ lengthComputable: true, loaded: file.size, total: file.size });
      this.onload();
    }
    abort() {
      this.onabort();
    }
  };
  try {
    let progress = 0;
    await api.uploadFile('data', 'docs/a', { size: 5, type: 'text/plain' }, 'csrf', {
      kind: 'objects',
      onProgress: (p) => (progress = p),
    });
    assert(request.url.startsWith('/console/api/user/objects/upload?'));
    assert(request.url.includes('path=docs%2Fa'));
    assert.equal(request.headers['X-CSRF-Token'], 'csrf');
    assert.equal(request.headers['Content-Type'], 'text/plain');
    assert.equal(progress, 1);
    const cancel = new AbortController();
    cancel.abort();
    await assert.rejects(
      api.uploadFile('dataset-7', 'a', { size: 5 }, 'csrf', { signal: cancel.signal }),
      { name: 'AbortError' },
    );
    assert.equal(sends, 1);
  } finally {
    globalThis.XMLHttpRequest = previous;
  }
});

test('registry views escape publisher data and keep Docker credentials external', async () => {
  const { catalogRoute, registryPath } = await import('../ui/app/user/navigation.mjs');
  assert.deepEqual(catalogRoute('registry/team%2Fapp?reference=latest'), {
    kind: 'registry',
    repository: 'team/app',
    reference: 'latest',
    prefix: '',
    manifests: false,
  });
  assert.equal(
    registryPath('team/app', 'sha256:abc'),
    '#/registry/team%2Fapp?reference=sha256%3Aabc',
  );
  const views = await import('../ui/app/user/registry/views.mjs');
  const root = views.repositories({
    configured: true,
    can_catalog: true,
    items: ['<script>'],
    next_cursor: null,
  });
  assert(!root.includes('<script>'));
  const image = {
    reference: 'latest',
    digest: 'sha256:' + 'a'.repeat(64),
    revision: 'b'.repeat(64),
    media_type: 'application/vnd.oci.image.manifest.v1+json',
    manifest_bytes: 200,
  };
  assert(
    !views
      .images({ items: [image], can_pull: true, can_delete: false }, 'team/app')
      .includes('data-registry-delete'),
  );
  assert(
    views
      .images({ items: [image], can_pull: true, can_delete: true }, 'team/app')
      .includes('data-registry-delete'),
  );
  const detail = views.detail({
    manifest: {
      image,
      image_bytes: null,
      created: null,
      artifact_type: null,
      subject: null,
      platforms: [],
      layers: [],
      annotations: { '<img>': '<script>' },
      manifest_preview: '{"name":"<script>"}',
      manifest_truncated: false,
    },
  });
  assert(!detail.includes('<img>') && !detail.includes('<script>'));
  assert(detail.includes('Manifest size'));
  const cli = views.commands(
    {
      endpoint: 'https://registry.example',
      can_pull: true,
      can_push: true,
      pull_aliases: ['reader'],
      push_aliases: ['writer'],
    },
    'team/app',
    'latest',
  );
  assert(cli.includes('$OIDC_ID_TOKEN'));
  assert(cli.includes('$LOCAL_IMAGE'));
  assert(cli.includes('reader') && cli.includes('writer'));
  assert(!cli.includes('csrf'));
});

test('registry routing uses the registry API and paginates without S3 or NFS requests', async () => {
  const { createPortal } = await import('../ui/app/user/main.mjs');
  const oldDocument = globalThis.document,
    oldFetch = globalThis.fetch;
  const elements = new Map(),
    requests = [];
  const session = {
    principal: 'registry-user',
    is_admin: false,
    role: 'Registry',
    csrf_token: 'csrf',
  };
  globalThis.document = {
    hidden: false,
    addEventListener() {},
    getElementById(id) {
      if (!elements.has(id))
        elements.set(id, {
          listeners: {},
          addEventListener(event, fn) {
            this.listeners[event] = fn;
          },
          setAttribute() {},
          close() {},
          reset() {},
          insertAdjacentHTML(_where, html) {
            this.innerHTML += html;
          },
          replaceChildren() {
            this.innerHTML = '';
          },
          close() {
            this.open = false;
          },
          reset() {},
          insertAdjacentHTML(_where, html) {
            this.innerHTML += html;
          },
          showModal() {
            this.open = true;
          },
          focus() {},
          hidden: false,
          innerHTML: '',
          textContent: '',
          value: '',
        });
      return elements.get(id);
    },
  };
  globalThis.fetch = async (url, options) => {
    if (url === '/console/api/user/containers') return new Response('{}', { status: 404 });
    requests.push({ url, options });
    if (url === '/auth/session') return new Response(JSON.stringify(session));
    if (url === '/console/api/user/registry/query') {
      const q = JSON.parse(options.body);
      return new Response(
        JSON.stringify({
          configured: true,
          items: q.repository ? [] : [q.after ? 'team/next' : 'team/app'],
          next_cursor: q.after ? null : 'opaque',
          can_catalog: true,
          can_create: false,
          can_pull: true,
          can_push: false,
          can_delete: false,
          endpoint: 'https://registry.example',
        }),
      );
    }
    throw Error(`unexpected backend ${url}`);
  };
  let portal;
  try {
    portal = createPortal({
      onSession() {},
      onExpired() {
        throw Error('unexpected logout');
      },
      onLogout() {},
    });
    await portal.show('registry', session);
    assert.equal(elements.get('user-title').textContent, 'Registry');
    assert(elements.get('user-content').innerHTML.includes('team/app'));
    assert.equal(elements.get('user-new-repository').hidden, true);
    assert.equal(elements.get('user-admin').hidden, true);
    elements.get('user-next').listeners.click();
    await new Promise((resolve) => setImmediate(resolve));
    assert(elements.get('user-content').innerHTML.includes('team/next'));
    assert.equal(elements.get('user-page-number').textContent, 'Page 2');
    await portal.show('registry/team%2Fapp', session);
    assert.equal(elements.get('user-title').textContent, 'team/app');
    assert(elements.get('user-content').innerHTML.includes('No images'));
    assert(!elements.get('user-content').innerHTML.includes('data-registry-delete'));
    assert(!requests.some((r) => r.url.includes('/files/') || r.url.includes('/catalog')));
  } finally {
    portal?.stop(true);
    globalThis.document = oldDocument;
    globalThis.fetch = oldFetch;
  }
});

test('ordinary batch upload stays create-only, stops on conflict, and keeps replacement single-file', async () => {
  const { createFileActions } = await import('../ui/app/user/files/actions.mjs');
  const oldDoc = globalThis.document,
    oldXHR = globalThis.XMLHttpRequest;
  const elements = new Map(),
    sent = [];
  globalThis.document = {
    addEventListener() {},
    getElementById(id) {
      if (!elements.has(id))
        elements.set(id, {
          listeners: {},
          addEventListener(name, fn) {
            this.listeners[name] = fn;
          },
          setAttribute() {},
          click() {},
          reset() {},
          insertAdjacentHTML(_where, html) {
            this.innerHTML += html;
          },
          showModal() {
            this.open = true;
          },
          close() {
            this.open = false;
          },
          focus() {},
          value: '',
          hidden: false,
          files: [],
        });
      return elements.get(id);
    },
  };
  globalThis.XMLHttpRequest = class {
    constructor() {
      this.headers = {};
      this.upload = {};
      this.status = 201;
      this.response = {};
    }
    open(method, url) {
      this.url = url;
    }
    setRequestHeader(k, v) {
      this.headers[k] = v;
    }
    send() {
      sent.push({ url: this.url, headers: this.headers });
      if (this.url.includes('path=docs%2Fexists')) this.status = 409;
      this.onload();
    }
    abort() {
      this.onabort();
    }
  };
  let actions;
  try {
    actions = createFileActions({
      context: () => ({
        kind: 'objects',
        share: 'data',
        path: 'docs/',
        csrf: 'csrf',
        can_upload: true,
        max_upload_bytes: 1000,
      }),
      onComplete() {},
    });
    const replace = {
      dataset: {
        itemOp: 'replace',
        item: encodeURIComponent(
          JSON.stringify({ path: 'docs/original', version: 'old-version', kind: 'file' }),
        ),
      },
    };
    const select = () =>
      elements.get('user-content').listeners.click({
        target: {
          closest(selector) {
            return selector === '[data-item-op]' ? replace : null;
          },
        },
      });
    select();
    elements.get('file-input').listeners.cancel();
    elements.get('user-upload').listeners.click();
    elements.get('file-input').files = [{ name: 'new', size: 3, type: 'text/plain' }];
    await elements.get('file-input').listeners.change();
    assert(!('If-Match' in sent[0].headers));
    assert(sent[0].url.includes('path=docs%2Fnew'));
    select();
    elements.get('file-input').files = [{ name: 'replacement', size: 3, type: 'text/plain' }];
    await elements.get('file-input').listeners.change();
    assert.equal(sent[1].headers['If-Match'], '"old-version"');
    assert(sent[1].url.includes('path=docs%2Foriginal'));
    assert.equal(elements.get('file-input').multiple, false);
    actions.stop();
    elements.get('user-upload').listeners.click();
    assert.equal(elements.get('file-input').multiple, true);
    elements.get('file-input').files = ['first', 'exists', 'untouched'].map((name) => ({ name, size: 3 }));
    await elements.get('file-input').listeners.change();
    assert.equal(sent.length, 4);
    assert(sent[2].url.includes('path=docs%2Ffirst'));
    assert(sent[3].url.includes('path=docs%2Fexists'));
    assert(sent.slice(2).every(({ headers }) => !('If-Match' in headers)));
    assert.match(elements.get('file-error').textContent, /1 of 3 uploads confirmed\. exists:/);
  } finally {
    actions?.stop(true);
    globalThis.document = oldDoc;
    globalThis.XMLHttpRequest = oldXHR;
  }
});

test('tooltips distinguish clipboard commands from data copies', async () => {
  const { description } = await import('../ui/app/controls/tooltip.mjs');
  const control = (attributes = {}, matches = false) => ({
    disabled: false,
    textContent: 'Copy',
    matches: (selector) => matches && selector.includes('data-registry-copy'),
    getAttribute: (key) => attributes[key] ?? null,
  });
  assert.equal(description(control({}, true)), 'Copy this command to the clipboard.');
  assert.equal(
    description(control({ 'data-item-op': 'copy' })),
    'Copy without overwriting the destination.',
  );
  assert.equal(
    description(control({ title: 'New share' })),
    'Create an independent NFS filesystem.',
  );
  assert.equal(
    description({ ...control({ 'data-disabled-reason': 'Read-only share' }), disabled: true }),
    'Read-only share',
  );
});

test('WebDAV connection instructions use the public origin and current directory', async () => {
  const { davConnection } = await import('../ui/app/user/files/views.mjs');
  const html = davConnection(
    { id: 'team-data' },
    'https://storage.example.test/dav/',
    'docs/a & b',
  );
  assert(html.includes('https://storage.example.test/dav/team-data/docs/a%20%26%20b/'));
  assert(html.includes('OIDC'));
  assert(html.includes('data-copy-dav'));
  assert.equal(davConnection({ id: 'team' }, null), '');
});

test('cluster view renders controller quorum, agent GC/S3-FIFO/EC metrics, audit log, and escapes untrusted fields', async () => {
  const { cluster, buildAdminOp, previewSummary } = await import('../ui/app/views/cluster.mjs');
  const { navigation } = await import('../ui/app/user/navigation.mjs');

  assert.deepEqual(navigation('#/admin/cluster', true), {
    mode: 'admin',
    page: 'cluster',
    denied: false,
  });
  assert.equal(navigation('#/admin/cluster', false).denied, true);
  assert.equal(navigation('#/cluster', false).denied, true);

  const clusterSnapshot = {
    mode: 'cluster',
    cluster_id: 'prod-<script>',
    revision: 7,
    term: 3,
    committed_order: 42,
    applied_order: 42,
    quorum_size: 2,
    ca_sha256_pin: 'abcdef0123456789abcdef0123456789',
    active_join_tokens: 2,
    issued_certs_count: 9,
    controllers: [
      {
        node_id: 'ctrl-1',
        addr: 'https://10.0.0.1:7443',
        is_leader: true,
        reachable: true,
        durable_order: 42,
      },
      {
        node_id: 'ctrl-2',
        addr: 'https://10.0.0.2:7443',
        is_leader: false,
        reachable: true,
        durable_order: 42,
      },
    ],
    agents: [
      {
        node_id: 'agent-<img>',
        rack: 'rack-a',
        rpc_addr: '10.0.0.11:7000',
        node_state: 'active',
        disk: {
          capacity_bytes: 1073741824,
          committed_bytes: 268435456,
          reusable_bytes: 16777216,
          oldest_pinned_snapshot_age_secs: 12,
          pending_free_segments: 4,
          gc_runs_total: 3,
          gc_reclaimed_bytes_total: 33554432,
        },
        memory: {
          used_bytes: 16777216,
          budget_bytes: 67108864,
          cache_bytes: 8388608,
          s3_fifo_small_entries: 12,
          s3_fifo_main_entries: 80,
          s3_fifo_ghost_entries: 5,
          s3_fifo_hits_total: 90,
          s3_fifo_misses_total: 10,
          s3_fifo_promotions_total: 14,
          elastic_reclaims_total: 2,
          elastic_reclaimed_bytes_total: 4194304,
          memory_denials_total: 0,
        },
        replication: {
          role: 'primary',
          term: 2,
          committed_order: 100,
          applied_order: 100,
          fenced: false,
          local_shards: 6,
          local_shard_bytes: 1048576,
          stripe_manifests: 2,
          last_reconcile: {
            stripes_scanned: 2,
            stripes_repaired: 1,
            brake_triggered: null,
          },
        },
      },
    ],
  };
  const auditLog = {
    head_seq: 1,
    entries: [
      {
        seq: 1,
        timestamp_ms: 1700000000000,
        actor: 'admin',
        actor_role: 'console',
        action: 'gc_trigger',
        target: 'agent-1',
        outcome: 'ok',
        detail: 'swept <script>',
        entry_hash: '0123456789abcdef',
      },
    ],
  };

  const html = cluster(snapshot, { clusterSnapshot, auditLog });
  assert(!html.includes('<script>'));
  assert(!html.includes('<img>'));
  assert(html.includes('prod-&lt;script&gt;'));
  assert(html.includes('agent-&lt;img&gt;'));
  assert(html.includes('ctrl-1') && html.includes('ctrl-2'));
  assert(html.includes('leader') && html.includes('follower'));
  assert(html.includes('90.0%') && html.includes('12 / 80 / 5'));
  assert(html.includes('2 stripes') && html.includes('repaired 1'));
  assert(html.includes('data-cluster-op="gc_trigger"'));
  assert(html.includes('data-cluster-op="join_token_issue"'));
  assert(html.includes('swept &lt;script&gt;'));

  const directHtml = cluster(snapshot, {
    clusterSnapshot: { mode: 'direct', agents: [] },
    auditLog: { head_seq: 0, entries: [] },
  });
  assert(directHtml.includes('Direct single-agent mode active'));
  assert(directHtml.includes('No storage agents connected'));

  assert.deepEqual(buildAdminOp('gc_trigger', 'agent-1', { dry_run: true }), {
    action: 'gc_trigger',
    target_node_id: 'agent-1',
    mark_timeout_ms: 5000,
    dry_run: true,
  });
  const modal = previewSummary({
    action: 'node_drain',
    target: 'agent-1',
    ttl_seconds: 60,
    confirmation_digest: 'deadbeefcafebabe0000',
    impact: 'Drain <agent-1>',
  });
  assert(modal.includes('node_drain') && modal.includes('60s'));
  assert(!modal.includes('<agent-1>') && modal.includes('&lt;agent-1&gt;'));
});

test('cluster view renders Phase 6 Online GC, snapshot pin alerts, Tier 2 auto-seal/orphan GC/brakes, Tier 1 sub-quorum/failover, and 2-step guarded ops', async () => {
  const { cluster, buildAdminOp } = await import('../ui/app/views/cluster.mjs');

  const clusterSnapshot = {
    mode: 'cluster',
    cluster_id: 'prod-phase6',
    revision: 12,
    term: 4,
    committed_order: 200,
    applied_order: 200,
    quorum_size: 2,
    ca_sha256_pin: '0123456789abcdef0123456789abcdef',
    active_join_tokens: 1,
    issued_certs_count: 6,
    controllers: [
      {
        node_id: 'ctrl-1',
        addr: 'https://10.0.0.1:7443',
        is_leader: true,
        reachable: true,
        durable_order: 200,
      },
    ],
    join_tokens: [
      {
        token_id: 'aabbccdd11223344aabbccdd11223344',
        role: 'agent',
        node_hint: 'agent-4',
        used_count: 0,
        max_uses: 1,
        revoked: false,
      },
    ],
    replica_groups: [
      {
        group_id: '11111111111111111111111111111111',
        leader_replica: '00000000000000000000000000000002',
        leader_node_id: 'agent-2',
        term: 5,
        quorum_size: 2,
        last_promotion_ms: 1700000500000,
        sub_quorum_fail_closed: true,
        members: [
          {
            replica_id: '00000000000000000000000000000002',
            node_id: 'agent-2',
            role: 'primary',
            node_state: 'active',
            reachable: true,
            term: 5,
            committed_order: 150,
            applied_order: 150,
            lag: 0,
          },
          {
            replica_id: '00000000000000000000000000000003',
            node_id: 'agent-3',
            role: 'follower',
            node_state: 'fenced',
            reachable: false,
            term: 4,
            committed_order: 140,
            applied_order: 138,
            lag: 12,
          },
        ],
      },
    ],
    agents: [
      {
        node_id: 'agent-2',
        rack: 'rack-b',
        rpc_addr: '10.0.0.12:7000',
        node_state: 'active',
        snapshot_pin_ttl_secs: 1800,
        disk: {
          capacity_bytes: 1000000000,
          committed_bytes: 860000000,
          reusable_bytes: 160000000,
          oldest_pinned_snapshot_age_secs: 1850,
          pending_free_segments: 7,
          gc_runs_total: 11,
          gc_reclaimed_bytes_total: 67108864,
          gc_adaptive_threshold_percent: 85,
        },
        memory: {
          used_bytes: 8388608,
          budget_bytes: 67108864,
          cache_bytes: 4194304,
          s3_fifo_small_entries: 10,
          s3_fifo_main_entries: 50,
          s3_fifo_ghost_entries: 3,
          s3_fifo_hits_total: 80,
          s3_fifo_misses_total: 20,
          s3_fifo_promotions_total: 6,
          elastic_reclaims_total: 1,
          elastic_reclaimed_bytes_total: 1048576,
          memory_denials_total: 0,
        },
        replication: {
          group: '11111111111111111111111111111111',
          role: 'primary',
          term: 5,
          committed_order: 150,
          applied_order: 148,
          fenced: false,
          local_shards: 9,
          local_shard_bytes: 3145728,
          stripe_manifests: 4,
          last_reconcile: {
            stripes_scanned: 4,
            stripes_healthy: 3,
            stripes_degraded: 1,
            stripes_unrecoverable: 0,
            stripes_repaired: 0,
            brake_triggered: {
              reason: 'cluster_unhealthy_ratio_exceeded',
              unhealthy_nodes: 2,
              total_nodes: 3,
              limit_bps: 3334,
            },
          },
          auto_seal: {
            sealed_segments_total: 4,
            sealed_bytes_total: 268435456,
            skipped_insufficient_domains_total: 2,
            errors_total: 0,
            last_seal_unix_ms: 1700000400000,
          },
          orphan_gc: {
            pending_deletes: 3,
            deleted_remote_shards_total: 5,
            deleted_local_orphans_total: 1,
            reclaimed_shard_bytes_total: 16777216,
            reverse_scrub_runs_total: 2,
          },
        },
      },
      {
        node_id: 'agent-3',
        rack: 'rack-c',
        rpc_addr: '10.0.0.13:7000',
        node_state: 'cordoned',
        snapshot_pin_ttl_secs: 1800,
        disk: {
          capacity_bytes: 1000000000,
          committed_bytes: 780000000,
          reusable_bytes: 80000000,
          oldest_pinned_snapshot_age_secs: 1250,
          pending_free_segments: 2,
          gc_runs_total: 5,
          gc_reclaimed_bytes_total: 16777216,
          gc_adaptive_threshold_percent: 70,
        },
        memory: {},
        replication: {
          group: '11111111111111111111111111111111',
          role: 'follower',
          term: 5,
          committed_order: 150,
          applied_order: 150,
          fenced: false,
          local_shards: 3,
          local_shard_bytes: 1048576,
          stripe_manifests: 4,
          last_reconcile: null,
          auto_seal: {
            sealed_segments_total: 0,
            sealed_bytes_total: 0,
            skipped_insufficient_domains_total: 0,
          },
          orphan_gc: {
            pending_deletes: 0,
            deleted_remote_shards_total: 0,
            deleted_local_orphans_total: 0,
            reclaimed_shard_bytes_total: 0,
          },
        },
      },
    ],
  };

  const html = cluster(snapshot, { clusterSnapshot, auditLog: { head_seq: 0, entries: [] } });

  // Online GC metrics + adaptive threshold tiers + snapshot pin TTL alerts
  assert(html.includes('86.0%'), 'missing disk utilization %');
  assert(html.includes('&lt;85% (high pressure &gt;=85% disk)'), 'missing <85% adaptive tier');
  assert(html.includes('&lt;70% (elevated 75–85% disk)'), 'missing <70% adaptive tier');
  assert(html.includes('Pin TTL exceeded'), 'missing exceeded snapshot pin TTL badge');
  assert(html.includes('Pin TTL approaching'), 'missing approaching snapshot pin TTL badge');
  assert(html.includes('7 segs'), 'missing pending_free_segments');

  // Tier 2 Auto-Seal, Orphan Shard GC, and SelfHealer safety brakes
  assert(html.includes('3 healthy · 1 degraded'), 'missing healthy/degraded stripes');
  assert(html.includes('4 segs (256 MiB) · 2 skipped'), 'missing AutoSealStats');
  assert(html.includes('3 pending · 5 remote / 1 local · 16.0 MiB'), 'missing OrphanShardGcStats');
  assert(html.includes('Brake active') && html.includes('Down-node circuit breaker (2/3 &gt; 33.34%)'));
  assert(html.includes('Brakes clear'));

  // Tier 1 Quorum & Auto-Failover + sub_quorum_fail_closed alert badge
  assert(html.includes('Sub-quorum fail-closed'), 'missing sub_quorum_fail_closed badge');
  assert(html.includes('Auto-failover blocked: fewer than 2 of 2 replicas are reachable'));
  assert(html.includes('2023-11-14T22:21:40.000Z'), 'missing last_promotion_ms ISO timestamp');
  assert(html.includes('lag 2'), 'missing replication lag');

  // Guarded admin op triggers (all 10 actions)
  for (const opName of [
    'join_token_issue',
    'join_token_revoke',
    'gc_trigger',
    'node_cordon',
    'node_uncordon',
    'node_drain',
    'node_maintenance',
    'repl_reconcile',
    'repl_step_down',
    'repl_promote',
  ]) {
    assert(html.includes(`data-cluster-op="${opName}"`), `missing guarded op button ${opName}`);
  }

  assert.deepEqual(
    buildAdminOp('repl_step_down', 'agent-2', {
      group: '11111111111111111111111111111111',
      expected_term: 5,
    }),
    {
      action: 'repl_step_down',
      target_node_id: 'agent-2',
      group: '11111111111111111111111111111111',
      expected_term: 5,
      drain_timeout_ms: 10000,
    },
  );
  assert.deepEqual(
    buildAdminOp('repl_promote', 'agent-3', {
      group: '11111111111111111111111111111111',
      new_term: 6,
      min_required_order: 150,
    }),
    {
      action: 'repl_promote',
      target_node_id: 'agent-3',
      group: '11111111111111111111111111111111',
      new_term: 6,
      min_required_order: 150,
      peers: [],
    },
  );
  assert.deepEqual(
    buildAdminOp('join_token_revoke', '', {
      token_id: 'aabbccdd11223344aabbccdd11223344',
    }),
    {
      action: 'join_token_revoke',
      token_id: 'aabbccdd11223344aabbccdd11223344',
    },
  );
});

test('non-expert UX enhancements render health verdicts, progressive disclosure, caution separation, and cluster tooltips', async () => {
  const { cluster } = await import('../ui/app/views/cluster.mjs');
  const { descriptions } = await import('../ui/app/controls/tooltip.mjs');

  const healthyOverview = overview(snapshot);
  assert(healthyOverview.includes('class="health-verdict '));
  assert(healthyOverview.includes('All systems healthy'));

  const fencedSnapshot = structuredClone(snapshot);
  fencedSnapshot.runtime.state = 'fenced';
  const fencedOverview = overview(fencedSnapshot);
  assert(fencedOverview.includes('is-attention'));
  assert(fencedOverview.includes('Writes fenced'));

  const clusterHtml = cluster(snapshot, {
    clusterSnapshot: {
      mode: 'cluster',
      cluster_id: 'ux-demo',
      revision: 3,
      term: 2,
      committed_order: 10,
      applied_order: 10,
      quorum_size: 2,
      ca_sha256_pin: '0123456789abcdef',
      active_join_tokens: 0,
      issued_certs_count: 2,
      controllers: [],
      agents: [
        {
          node_id: 'agent-ux',
          rpc_addr: '127.0.0.1:7000',
          node_state: 'active',
          disk: { capacity_bytes: 1000, committed_bytes: 250, reusable_bytes: 50, gc_runs_total: 1 },
          memory: { used_bytes: 100, budget_bytes: 400, s3_fifo_hits_total: 9, s3_fifo_misses_total: 1 },
        },
      ],
    },
    auditLog: { head_seq: 1, entries: [] },
  });
  assert(clusterHtml.includes('class="cluster-summary-bar"'));
  assert(clusterHtml.includes('<details class="tech-details">'));
  assert(clusterHtml.includes('Technical diagnostics'));
  assert(clusterHtml.includes('action-group-caution'));
  assert(clusterHtml.includes('Routine maintenance'));
  assert(descriptions['Trigger GC']);
  assert(descriptions['Drain']);
});

test('redesigned user workspace shell, account range matrix, and admin OIDC/SAML/SCIM access view render safely without I/O', async () => {
  const html = await readFile(new URL('../ui/index.html', import.meta.url), 'utf8');
  assert(html.includes('class="user-sidebar"'));
  assert(html.includes('id="user-profile-popover"'));
  assert(!html.includes('class="user-rail-status"'));
  assert(!html.includes('id="user-scope-pill"'));
  assert(!html.includes('id="user-range-strip"'));
  assert(html.includes('id="saml-login"'));

  const { account, buckets } = await import('../ui/app/user/views.mjs');
  const session = {
    principal: 'alice',
    provider: 'saml',
    is_admin: false,
    role: 'role:viewer',
    expires_at: 2000000000,
    viewer_range: {
      access_level: 'scoped_editor',
      provider: 'saml',
      display_name: '<Alice>',
      email: 'alice@example.com',
      scim_managed: true,
      scim_active: true,
      groups: ['finance-team'],
      permissions_revision: 'rev123',
      spaces: {
        buckets: {
          accessible: true,
          can_create: false,
          can_write: true,
          can_delete: false,
          count: 1,
          targets: [
            {
              id: 'documents',
              name: 'documents',
              access: 'read_write',
              read_only: false,
              allow_patterns: ['objects:*:documents/team-a/*'],
              deny_patterns: ['objects:*:documents/team-a/private/*'],
            },
          ],
        },
        files: { accessible: false, can_create: false, can_write: false, can_delete: false, webdav: false, count: 0, targets: [] },
        registry: { configured: true, accessible: true, can_catalog: true, can_pull: true, can_push: false, can_delete: false, patterns: ['team-a/*'] },
      },
      effective_rules: [
        { resource: 'objects', action: '*', object: 'documents/team-a/*', effect: 'allow', source: 'role:viewer' },
      ],
    },
  };

  const bktHtml = buckets(['documents'], '', 1, [], session.viewer_range);
  assert(bktHtml.includes('data-tooltip="'));
  assert(bktHtml.includes('Read &amp; write'));

  const accHtml = account(session);
  assert(!accHtml.includes('<Alice>'));
  assert(accHtml.includes('&lt;Alice&gt;'));
  assert(accHtml.includes('documents/team-a/*'));
  assert(accHtml.includes('Policy rules (1)'));

  const { access } = await import('../ui/app/views/access.mjs');
  const accessHtml = access(snapshot, {
    authStatus: {
      oidc_configured: true,
      oidc_issuer: 'https://oidc.example.com',
      saml_configured: true,
      saml_entity_id: 'https://saml.example.com/idp',
      scim_configured: true,
      rbac_configured: true,
      rbac_scopes: ['groups', 'scim_groups'],
      rbac_revision: 'rev123',
      local_admin_initialized: true,
      local_admin_disabled: false,
    },
    session,
    directory: {
      scim_enabled: true,
      users: [{ id: 'u1', user_name: '<img>', display_name: '<img>', email: 'u@x', active: true, groups: ['g1'], roles: [] }],
      groups: [{ id: 'g1', display_name: 'team-a', members: [{ value: 'u1' }] }],
      tokens: [{ id: 't1', name: 'okta', prefix: 'scim_abcd', revoked: false }],
    },
  });
  assert(!accessHtml.includes('<img>'));
  assert(accessHtml.includes('SAML 2.0'));
  assert(accessHtml.includes('SCIM 2.0'));
  assert(!accessHtml.includes('Preview viewer range'));
});

test('selection-based operations, hover tooltips, and EN/KO multi-language support work cleanly', async () => {
  const html = await readFile(new URL('../ui/index.html', import.meta.url), 'utf8');
  assert(html.includes('<select id="operation-confirmation"'));
  assert(html.includes('<select id="admin-op-confirmation"'));
  assert(html.includes('data-lang-select'));
  assert(html.includes('/console/assets/brand/logo-inverse.svg'));

  const { getLocale, setLocale, t } = await import('../ui/app/i18n.mjs');
  const { management, operationFields, operations } = await import(
    '../ui/app/views/management.mjs'
  );
  const opsSnap = structuredClone(snapshot);
  opsSnap.management = ['analyze', 'join', 'grow', 'drain', 'plan_placement'];
  opsSnap.jobs = [];
  assert.equal(getLocale(), 'en');
  const enOps = operations(opsSnap, { placementPreset: 'current' });
  assert(enOps.includes('<select id="placement-preset">'));
  assert(enOps.includes('data-tooltip="'));
  assert(enOps.includes('<select id="management-action-select"'));
  assert(enOps.includes('data-manage-run'));
  assert(enOps.includes('id="management-action-hint"'));
  const growFields = operationFields(opsSnap, 'grow');
  assert(growFields.includes('<select id="operation-capacity"'));
  assert(!growFields.includes('type="number"'));
  assert(management(opsSnap).includes('Expand device'));
  assert(overview(opsSnap).includes('All systems healthy'));
  assert(volumes(opsSnap).includes('Registered capacity'));
  assert(activity(opsSnap).includes('All statuses'));

  setLocale('ko');
  try {
    assert.equal(getLocale(), 'ko');
    assert.equal(t('nav.operations'), '풀 관리');
    const koOps = operations(opsSnap, { placementPreset: 'sample' });
    assert(koOps.includes('디바이스 확장'));
    assert(koOps.includes('샘플 3노드 클러스터'));
    assert(koOps.includes('data-tooltip="'));
    assert(overview(opsSnap).includes('모든 시스템 정상'));
    assert(volumes(opsSnap).includes('등록된 용량'));
    assert(activity(opsSnap).includes('전체 상태'));
  } finally {
    setLocale('en');
  }
});

test('cluster agent cards embed disk inventory and compact list-select actions', async () => {
  const { cluster } = await import('../ui/app/views/cluster.mjs');
  const html = cluster(snapshot, {
    clusterSnapshot: {
      mode: 'direct',
      cluster_id: 'disk-demo',
      controllers: [],
      agents: [
        {
          node_id: 'agent-disk-1',
          rpc_addr: '127.0.0.1:7000',
          pool_id: 'pool-a',
          node_state: 'active',
          disk: { capacity_bytes: 2048, committed_bytes: 1024, reusable_bytes: 128, gc_runs_total: 2 },
          memory: {},
          devices: [
            {
              id: 0,
              uuid: 'u0',
              kind: 'image',
              path: '/var/lib/<gamja>/disk0.img',
              state: 'ready',
              capacity_bytes: 2048,
              committed_bytes: 1024,
            },
          ],
        },
        {
          node_id: 'agent-disk-fallback',
          rpc_addr: '127.0.0.1:7001',
          pool_id: snapshot.volume.id,
          node_state: 'cordoned',
          disk: { capacity_bytes: 4096, committed_bytes: 512, reusable_bytes: 0, gc_runs_total: 0 },
          memory: {},
        },
      ],
    },
    auditLog: { head_seq: 0, entries: [] },
  });
  assert(html.includes('<details class="tech-details agent-disks-details">'));
  assert(html.includes('Disks (1)'));
  assert(html.includes('/var/lib/&lt;gamja&gt;/disk0.img'));
  assert(!html.includes('/var/lib/<gamja>/disk0.img'));
  assert(html.includes(snapshot.devices[0].uuid));
  assert(html.includes('<select class="action-select" data-agent-action'));
  assert(html.includes('data-agent-run'));
});

test('custom dropdown and monochrome list styles cover all selects cleanly', async () => {
  const css = await readFile(new URL('../ui/styles/select.css', import.meta.url), 'utf8');
  assert(css.includes('.choice-native'));
  assert(css.includes('.choice.is-compact'));
  assert(css.includes('.choice.is-rail'));
  assert(css.includes('.choice-group-label'));
  assert(css.includes('.choice-option-desc'));
  assert(css.includes('position: fixed'));
  const selectMod = await import('../ui/app/controls/select.mjs');
  assert.equal(typeof selectMod.enhanceSelects, 'function');
  assert.equal(typeof selectMod.syncSelect, 'function');
});

test('unified bottom-left rail dock, 5-menu Admin IA, and master-detail views work consistently', async () => {
  const html = await readFile(new URL('../ui/index.html', import.meta.url), 'utf8');
  const userFooter = html.match(/<div class="user-sidebar-footer">[\s\S]*?<\/aside>/)?.[0] || '';
  const userHeader = html.match(/<header class="user-header">[\s\S]*?<\/header>/)?.[0] || '';
  const adminFooter = html.match(/<div class="sidebar-bottom">[\s\S]*?<\/aside>/)?.[0] || '';
  const adminHeader = html.match(/<header class="topbar">[\s\S]*?<\/header>/)?.[0] || '';
  assert(userFooter.includes('data-space-select') && userFooter.includes('data-lang-select'));
  assert(adminFooter.includes('data-space-select') && adminFooter.includes('data-lang-select'));
  assert(!userHeader.includes('data-lang-select') && !userHeader.includes('data-space-select'));
  assert(!adminHeader.includes('data-lang-select') && !adminHeader.includes('data-space-select'));

  const navMatches = [...html.matchAll(/data-nav="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(navMatches, ['overview', 'cluster', 'activity', 'volumes', 'access']);

  const { navigation } = await import('../ui/app/user/navigation.mjs');
  assert.equal(navigation('#/admin/nodes', true).page, 'nodes');
  assert.equal(navigation('#/admin/pool', true).page, 'pool');

  const { cluster } = await import('../ui/app/views/cluster.mjs');
  const clHtml = cluster(snapshot, {
    clusterSnapshot: {
      mode: 'direct',
      agents: [{ node_id: 'node-a', rpc_addr: '127.0.0.1:7000', disk: {}, memory: {} }],
    },
    auditLog: { head_seq: 0, entries: [] },
  });
  assert(clHtml.includes('class="master-detail"'));
  assert(clHtml.includes('data-select-node="node-a"'));
  assert(clHtml.includes('id="node-search"') && clHtml.includes('id="node-state-filter"'));

  const volHtml = volumes(snapshot);
  assert(volHtml.includes('class="master-detail"'));
  assert(volHtml.includes('data-select-device="0"'));
  assert(volHtml.includes('id="device-search"') && volHtml.includes('id="device-state-filter"'));

  const actHtml = activity(snapshot, {
    auditLog: {
      head_seq: 1,
      entries: [{ seq: 1, timestamp_ms: 1700000000000, actor: 'admin', actor_role: 'admin', action: 'gc_trigger', target: 'node-a', outcome: 'ok', detail: 'done', entry_hash: 'abcd' }],
    },
  });
  assert(actHtml.includes('data-select-audit="1"'));
  assert(actHtml.includes('id="audit-search"') && actHtml.includes('id="audit-outcome-filter"'));
  assert(clHtml.includes('data-pagination="Nodes"'));
  assert(volHtml.includes('data-pagination="Devices"'));
  assert(actHtml.includes('data-pagination="Operations"') && actHtml.includes('data-pagination="Audit"'));

  const multiAudit = Array.from({ length: 36 }, (_, i) => ({
    seq: i + 1,
    timestamp_ms: 1700000000000 + i * 1000,
    actor: 'admin',
    actor_role: 'admin',
    action: 'gc_trigger',
    target: 'node-a',
    outcome: 'ok',
    detail: `entry ${i + 1}`,
    entry_hash: 'abcd',
  }));
  const pagedAuditHtml = activity(snapshot, { auditLog: { head_seq: 36, entries: multiAudit }, auditPage: 1 });
  assert(pagedAuditHtml.includes('data-page-action="page-2"'));
  assert(pagedAuditHtml.includes('class="page-ellipsis"'));
  assert(pagedAuditHtml.includes('data-page-action="page-5"'));
  assert(pagedAuditHtml.includes('data-page-action="page-6"'));
});

test('UI primitives, asset manifest, strict CSP, i18n parity, RBAC filters, and WCAG AA tokens hold', async () => {
  const primitives = await import('../ui/app/views/primitives.mjs');
  const rowHtml = primitives.masterRow({
    attr: 'data-select-test',
    value: '<xss>',
    title: '<script>x</script>',
    sub: '"sub"',
    selected: true,
  });
  assert(rowHtml.includes('data-select-test="&lt;xss&gt;"'));
  assert(rowHtml.includes('&lt;script&gt;x&lt;/script&gt;'));
  assert(!rowHtml.includes('<script>'));

  const kvHtml = primitives.keyValueList([['<b>Key</b>', 'val', { mono: true, title: '"tip"' }]]);
  assert(kvHtml.includes('&lt;b&gt;Key&lt;/b&gt;'));
  assert(kvHtml.includes('class="mono"'));

  const { renderProfilePopover } = await import('../ui/app/user/views.mjs');
  const popHtml = renderProfilePopover(
    { principal: 'bob', provider: 'oidc', is_admin: true, role: '<bob>', viewer_range: { groups: ['<grp>'] } },
    { admin: true },
  );
  assert(popHtml.includes('&lt;bob&gt;') && !popHtml.includes('<bob>'));
  assert(popHtml.includes('&lt;grp&gt;') && !popHtml.includes('<grp>'));

  const rbacHtml = access(snapshot, {
    authStatus: { rbac_configured: true, rbac_scopes: ['groups'], local_admin_initialized: true },
    rbacPolicy: {
      policy_csv: 'p, role:reader, objects, read, docs/*, allow\np, role:reader, objects, delete, docs/*, deny',
      revision: 'r1',
    },
    rbacQuery: 'delete',
    rbacEffect: 'deny',
  });
  assert(rbacHtml.includes('id="rbac-search"') && rbacHtml.includes('id="rbac-effect-filter"'));
  assert(rbacHtml.includes('delete') && !rbacHtml.includes('>read<'));

  // Walk crates/dashboard/ui to verify asset registration, strict CSP, and complete i18n key parity
  const uiRoot = new URL('../ui/', import.meta.url);
  const walk = async (dirUrl, rel = '') => {
    const out = [];
    for (const entry of await readdir(dirUrl, { withFileTypes: true })) {
      const nextRel = rel ? `${rel}/${entry.name}` : entry.name;
      const nextUrl = new URL(`${entry.name}${entry.isDirectory() ? '/' : ''}`, dirUrl);
      if (entry.isDirectory()) out.push(...(await walk(nextUrl, nextRel)));
      else out.push({ rel: nextRel, url: nextUrl });
    }
    return out;
  };
  const uiFiles = await walk(uiRoot);
  const assetsRs = await readFile(new URL('../src/assets/mod.rs', import.meta.url), 'utf8');
  for (const { rel } of uiFiles) {
    if (rel.endsWith('.mjs') || rel.endsWith('.css')) {
      assert(assetsRs.includes(rel), `unregistered UI asset in assets/mod.rs: ${rel}`);
    }
  }

  const i18nSource = await readFile(new URL('../ui/app/i18n.mjs', import.meta.url), 'utf8');
  const dictMatch = i18nSource.match(/en:\s*\{([\s\S]*?)\n  \},\s*\n\s*ko:\s*\{([\s\S]*?)\n  \}/);
  assert(dictMatch, 'i18n.mjs must define en and ko dictionaries');
  const enKeys = new Set([...dictMatch[1].matchAll(/['"]([^'"]+)['"]\s*:/g)].map((m) => m[1]));
  const koKeys = new Set([...dictMatch[2].matchAll(/['"]([^'"]+)['"]\s*:/g)].map((m) => m[1]));
  assert.deepEqual([...enKeys].filter((k) => !koKeys.has(k)), [], 'EN keys missing in KO');
  assert.deepEqual([...koKeys].filter((k) => !enKeys.has(k)), [], 'KO keys missing in EN');

  for (const { rel, url } of uiFiles) {
    if (!rel.endsWith('.html') && !rel.endsWith('.mjs')) continue;
    const text = await readFile(url, 'utf8');
    assert(!/\bstyle\s*=\s*["'`]/i.test(text), `inline style attribute forbidden by CSP in ${rel}`);
    assert(!/\bon[a-z]+\s*=\s*["']/i.test(text), `inline event handler forbidden by CSP in ${rel}`);
    if (rel.endsWith('.mjs') && rel !== 'app/i18n.mjs') {
      for (const m of text.matchAll(/\bt\(\s*['"]([a-z0-9._-]+)['"]/g)) {
        assert(enKeys.has(m[1]) && koKeys.has(m[1]), `missing i18n key ${m[1]} used in ${rel}`);
      }
    }
    if (rel.endsWith('.html')) {
      for (const m of text.matchAll(/data-i18n(?:-(?:placeholder|tooltip))?="([^"]+)"/g)) {
        assert(enKeys.has(m[1]) && koKeys.has(m[1]), `missing i18n key ${m[1]} used in ${rel}`);
      }
    }
  }

  // Verify WCAG 2.1 AA (>= 4.5:1) contrast for light-surface and dark-surface text tokens
  const tokensCss = await readFile(new URL('../ui/styles/tokens.css', import.meta.url), 'utf8');
  const tokens = Object.fromEntries(
    [...tokensCss.matchAll(/(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})/g)].map((m) => [m[1], m[2]]),
  );
  const lum = (hex) => {
    const rgb = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
    const [r, g, b] = rgb.map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const ratio = (a, b) => {
    const [l1, l2] = [lum(a), lum(b)].sort((x, y) => y - x);
    return (l1 + 0.05) / (l2 + 0.05);
  };
  for (const fg of ['--ink', '--ink-2', '--muted', '--subtle']) {
    for (const bg of ['--surface', '--canvas', '--soft']) {
      const r = ratio(tokens[fg], tokens[bg]);
      assert(r >= 4.5, `${fg} on ${bg} contrast ${r.toFixed(2)}:1 < 4.5:1`);
    }
  }
  for (const fg of ['--rail-ink', '--rail-secondary', '--rail-muted', '--surface']) {
    for (const bg of ['--sidebar', '--ink', '--rail-surface', '--rail-hover']) {
      const r = ratio(tokens[fg], tokens[bg]);
      assert(r >= 4.5, `${fg} on ${bg} contrast ${r.toFixed(2)}:1 < 4.5:1`);
    }
  }
});

test('admin overview and pool render logical storage usage with null-vs-zero semantics, truncation, filtering, pagination, and XSS escaping', async () => {
  const { setLocale } = await import('../ui/app/i18n.mjs');
  const s = structuredClone(snapshot);
  s.storage_usage_summary = {
    total_logical_bytes: 1572864,
    total_stored_bytes: null,
    total_items: 35,
    bucket_logical_bytes: 1048576,
    share_logical_bytes: 524288,
    registry_logical_bytes: 0,
    bucket_count: 2,
    share_count: 1,
    registry_count: 1,
    truncated: true,
    captured_at_ms: 1794582000000,
  };
  s.storage_usage = [
    {
      kind: 'bucket',
      id: 'bkt-1',
      name: 'prod-<script>alert(1)</script>',
      dataset: 101,
      logical_bytes: 1048576,
      stored_bytes: null,
      item_count: 20,
      truncated: true,
      read_only: false,
      owner: 'owner-<img>',
      updated_at_ms: 1794581990000,
    },
    {
      kind: 'share',
      id: 'shr-1',
      name: 'team-docs',
      dataset: 202,
      logical_bytes: 524288,
      stored_bytes: 262144,
      item_count: 15,
      truncated: false,
      read_only: true,
      owner: 'alice',
      updated_at_ms: null,
    },
    {
      kind: 'registry',
      id: 'reg-1',
      name: 'empty-repo',
      dataset: null,
      logical_bytes: 0,
      stored_bytes: 0,
      item_count: 0,
      truncated: false,
      read_only: false,
      owner: null,
      updated_at_ms: null,
    },
    {
      kind: 'bucket',
      id: 'bkt-null',
      name: 'unmeasured-bucket',
      dataset: 103,
      logical_bytes: null,
      stored_bytes: null,
      item_count: null,
      truncated: false,
      read_only: false,
      owner: null,
      updated_at_ms: null,
    },
  ];

  const ovHtml = overview(s);
  assert(ovHtml.includes('Logical storage usage'));
  assert(ovHtml.includes('≥ 1.50 MiB'));
  assert(ovHtml.includes('≥ 1.0 MiB'));
  assert(ovHtml.includes('512 KiB'));
  assert(ovHtml.includes('0 B'));
  assert(ovHtml.includes('Bounded scan'));
  assert(ovHtml.includes('href="#/admin/volumes"'));

  const nullOverview = overview(snapshot);
  assert(nullOverview.includes('Logical storage usage'));
  assert(nullOverview.includes('Unmeasured'));

  const volHtml = volumes(s);
  assert(volHtml.includes('id="storage-usage-panel"'));
  assert(volHtml.includes('id="usage-search"'));
  assert(volHtml.includes('id="usage-kind-filter"'));
  assert(volHtml.includes('data-pagination="StorageUsage"'));
  assert(volHtml.includes('data-select-usage="bucket:bkt-1"'));
  assert(volHtml.includes('data-detail-usage="bucket:bkt-1"'));
  assert(!volHtml.includes('<script>alert(1)</script>'));
  assert(!volHtml.includes('owner-<img>'));
  assert(volHtml.includes('prod-&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert(volHtml.includes('owner-&lt;img&gt;'));
  assert(volHtml.includes('≥ 1.0 MiB'));
  assert(volHtml.includes('Bounded scan cap reached'));
  assert(volHtml.includes('Read &amp; write'));
  assert(volHtml.includes('Read-only'));
  assert(volHtml.includes('101'));

  // Null-vs-zero semantics: unmeasured bucket shows '—' (not '0 B'), while empty registry shows '0 B'
  const unmeasuredRow = volumes(s, { usageQuery: 'unmeasured-bucket' });
  assert(unmeasuredRow.includes('data-select-usage="bucket:bkt-null"'));
  assert(!unmeasuredRow.includes('data-select-usage="registry:reg-1"'));
  assert(unmeasuredRow.includes('>—<'));

  const emptyRepoRow = volumes(s, { usageKind: 'registry' });
  assert(emptyRepoRow.includes('data-select-usage="registry:reg-1"'));
  assert(!emptyRepoRow.includes('data-select-usage="share:shr-1"'));
  assert(emptyRepoRow.includes('0 B'));
  assert(emptyRepoRow.includes('0 items'));

  // Search by owner works and no-match shows empty state
  const byOwner = volumes(s, { usageQuery: 'ALICE' });
  assert(byOwner.includes('data-select-usage="share:shr-1"'));
  assert(!byOwner.includes('data-select-usage="bucket:bkt-1"'));
  assert(volumes(s, { usageQuery: 'no-such-space' }).includes('No matching storage spaces'));

  // StorageUsage pagination (page size 6)
  const many = structuredClone(s);
  many.storage_usage = Array.from({ length: 13 }, (_, i) => ({
    kind: 'bucket',
    id: `b-${i}`,
    name: `bucket-${String(i).padStart(2, '0')}`,
    dataset: i,
    logical_bytes: (i + 1) * 1024,
    stored_bytes: null,
    item_count: i + 1,
    truncated: false,
    read_only: false,
    owner: null,
    updated_at_ms: null,
  }));
  const page1 = volumes(many, { usagePage: 1 });
  assert(page1.includes('data-select-usage="bucket:b-0"'));
  assert(page1.includes('data-select-usage="bucket:b-5"'));
  assert(!page1.includes('data-select-usage="bucket:b-6"'));
  assert(page1.includes('Page 1 of 3'));
  const page2 = volumes(many, { usagePage: 2 });
  assert(page2.includes('data-select-usage="bucket:b-6"'));
  assert(!page2.includes('data-select-usage="bucket:b-0"'));
  assert(page2.includes('Page 2 of 3'));

  // Korean locale renders translated labels
  setLocale('ko');
  try {
    assert(overview(s).includes('논리 스토리지 사용량'));
    assert(volumes(s).includes('스토리지 공간별 사용량'));
  } finally {
    setLocale('en');
  }
});

test('user space views render per-storage logical usage strips, inspector cards, account breakdown pagination, and XSS escaping', async () => {
  const { buckets, objects, account } = await import('../ui/app/user/views.mjs');
  const { shares, directory } = await import('../ui/app/user/files/views.mjs');
  const { repositories } = await import('../ui/app/user/registry/views.mjs');

  const usage = {
    summary: {
      total_logical_bytes: 1572864,
      total_stored_bytes: null,
      total_items: 25,
      bucket_logical_bytes: 1048576,
      share_logical_bytes: 524288,
      registry_logical_bytes: 0,
      bucket_count: 1,
      share_count: 1,
      registry_count: 1,
      truncated: true,
      captured_at_ms: 1794582000000,
    },
    spaces: [
      {
        kind: 'bucket',
        id: 'documents',
        name: 'documents',
        dataset: 101,
        logical_bytes: 1048576,
        stored_bytes: 524288,
        item_count: 20,
        truncated: true,
        read_only: false,
        owner: null,
        updated_at_ms: 1794581990000,
      },
      {
        kind: 'share',
        id: 'dataset-7',
        name: 'Team <script>files</script>',
        dataset: 202,
        logical_bytes: 524288,
        stored_bytes: null,
        item_count: 5,
        truncated: false,
        read_only: true,
        owner: null,
        updated_at_ms: null,
      },
      {
        kind: 'registry',
        id: 'team/app',
        name: 'team/app',
        dataset: null,
        logical_bytes: 0,
        stored_bytes: 0,
        item_count: 0,
        truncated: false,
        read_only: false,
        owner: null,
        updated_at_ms: null,
      },
    ],
  };

  // Buckets list usage strip & per-bucket row bar
  const bktHtml = buckets(['documents'], '', 1, [], null, usage);
  assert(bktHtml.includes('user-usage-strip'));
  assert(bktHtml.includes('≥ 1.0 MiB'));
  assert(bktHtml.includes('≥ 20 objects'));
  assert(bktHtml.includes('class="progress listing-usage-bar"'));
  assert(bktHtml.includes('Bounded scan'));

  // Objects inspector rail Bucket logical usage card
  const objHtml = objects(
    { objects: [], prefixes: [], can_upload: true },
    '',
    'documents',
    { inspector: true, endpoint: 'https://s3.example.com', usage },
  );
  assert(objHtml.includes('Bucket logical usage'));
  assert(objHtml.includes('≥ 1.0 MiB'));
  assert(objHtml.includes('≥ 512 KiB'));
  assert(objHtml.includes('Connect via S3'));

  // File shares list + directory inspector rail
  const shrList = shares(
    [{ id: 'dataset-7', name: 'Team <script>files</script>', host: 'nfs.example', port: 2049, read_only: true }],
    '',
    1,
    [],
    null,
    usage,
  );
  assert(shrList.includes('user-usage-strip'));
  assert(shrList.includes('512 KiB'));
  assert(shrList.includes('5 files'));
  assert(!shrList.includes('<script>files</script>'));
  const dirHtml = directory(
    { entries: [], read_only: true },
    { id: 'dataset-7', name: 'Team files', host: 'nfs.example', port: 2049, read_only: true },
    '',
    { inspector: true, usage },
  );
  assert(dirHtml.includes('Share logical usage'));
  assert(dirHtml.includes('512 KiB'));

  // Registry repositories usage strip + zero-bytes row
  const regHtml = repositories({ configured: true, can_catalog: true, items: ['team/app'] }, usage);
  assert(regHtml.includes('user-usage-strip'));
  assert(regHtml.includes('0 B'));
  assert(regHtml.includes('0 images'));

  // Account usage breakdown, XSS escaping, and AccountUsage pagination
  const manyUsage = {
    summary: usage.summary,
    spaces: [
      ...usage.spaces,
      ...Array.from({ length: 6 }, (_, i) => ({
        kind: 'bucket',
        id: `extra-${i}`,
        name: `extra-${i}`,
        dataset: 300 + i,
        logical_bytes: 1024 * (i + 1),
        stored_bytes: null,
        item_count: i + 1,
        truncated: false,
        read_only: false,
        owner: null,
        updated_at_ms: null,
      })),
    ],
  };
  const session = {
    principal: 'alice',
    provider: 'oidc',
    is_admin: false,
    role: 'role:viewer',
    expires_at: 2000000000,
  };
  const acc1 = account(session, { usage: manyUsage, usagePage: 1 });
  assert(acc1.includes('Storage usage breakdown'));
  assert(acc1.includes('data-pagination="AccountUsage"'));
  assert(acc1.includes('Page 1 of 2'));
  assert(!acc1.includes('<script>files</script>'));
  assert(acc1.includes('Team &lt;script&gt;files&lt;/script&gt;'));
  const acc2 = account(session, { usage: manyUsage, usagePage: 2 });
  assert(acc2.includes('Page 2 of 2'));
  assert(acc2.includes('extra-5'));
  assert(!acc2.includes('documents'));

  // Unmeasured usage (null) renders '—' rather than fabricated zero
  const unmeasuredBuckets = buckets(['documents'], '', 1, [], null, null);
  assert(unmeasuredBuckets.includes('Unmeasured'));
  assert(unmeasuredBuckets.includes('>—<'));
});

test('tables and vector engine panel renders schemas, partitions, vector stats, TTL/GSI lag, EN/KO i18n, XSS escaping, and guarded ops', async () => {
  const { cluster, buildAdminOp } = await import('../ui/app/views/cluster.mjs');
  const { tablesPanel } = await import('../ui/app/views/tables.mjs');
  const { setLocale } = await import('../ui/app/i18n.mjs');

  const clusterSnapshot = {
    mode: 'cluster',
    cluster_id: 'prod-table',
    revision: 5,
    term: 2,
    committed_order: 20,
    applied_order: 20,
    quorum_size: 1,
    ca_sha256_pin: '0123456789abcdef',
    active_join_tokens: 0,
    issued_certs_count: 1,
    controllers: [],
    agents: [],
    table_telemetry: {
      read_ops_total: 120,
      write_ops_total: 45,
      read_errors_total: 0,
      write_errors_total: 1,
      vector_query_errors_total: 2,
      items_total: 500,
      total_bytes: 1048576,
      cdc_events_pending: 7,
      partition_splits_total: 3,
      vector_queries_total: 88,
      vector_recall_ratio: 0.962,
      vector_oversample: 4,
      vector_nprobe: 8,
      vector_segments: 5,
      vector_segment_bytes: 262144,
      vector_compacted_delta_total: 420,
      vector_hot_extent_bytes: 98304,
      vector_cold_lrc_range_bytes_total: 8192,
      vector_cold_lrc_segment_bytes: 131072,
      vector_cold_cache_hits_total: 17,
      vector_cold_cache_misses_total: 4,
      vector_spfresh_splits_total: 9,
      vector_spfresh_merges_total: 2,
      vector_rabitq4_fastscan_queries_total: 64,
    },
    tables: [
      {
        table_id: 1,
        name: 'embeddings-<script>x</script>',
        partition_key: { name: 'pk', kind: 'String' },
        sort_key: { name: 'sk', kind: 'Number' },
        lsi_count: 1,
        gsi_count: 1,
        secondary_indexes: [
          {
            name: 'lsi_time',
            kind: 'LSI',
            partition_key: null,
            sort_key: { name: 'ts', kind: 'Number' },
            projection: 'ALL',
          },
          {
            name: 'gsi_tag',
            kind: 'GSI',
            partition_key: { name: 'tag', kind: 'String' },
            sort_key: { name: 'sk', kind: 'Number' },
            projection: 'KEYS_ONLY',
          },
        ],
        vector_indexes: [
          {
            name: 'vec_emb',
            vector_attr: 'emb_<img>',
            dimension: 384,
            metric: 'Cosine',
            quantization: 'Int8Scalar',
            nlist: 16,
          },
        ],
        sparse_indexes: [
          {
            name: 'bm25_body',
            attribute: 'body_text',
            metric: 'BM25',
            k1_millis: 1200,
            b_millis: 750,
            tokenizer: 'UnicodeWordCjk2Gram',
          },
        ],
        payload_indexes: [
          { name: 'pl_tenant', attribute: 'tenant', field_type: 'Keyword' },
          { name: 'pl_score', attribute: 'rank_num', field_type: 'Numeric' },
          { name: 'pl_active', attribute: 'is_active', field_type: 'Bool' },
          { name: 'pl_tags', attribute: 'tags', field_type: 'TagSet' },
        ],
        multi_vector_indexes: [
          {
            name: 'mv_colbert',
            attribute: 'tok_embs',
            dimensions: 128,
            metric: 'Dot',
            compression: 'RaBitQ4',
          },
        ],
        ttl_attr: 'expires_at',
        ttl_enabled: true,
        read_capacity_units: 100,
        write_capacity_units: 50,
        directory_epoch: 2,
        partition_count: 2,
        partitions: [
          {
            partition_id: 11,
            group_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            epoch: 2,
            start_key_hex: '',
            end_key_hex: '10706b2d353000',
          },
          {
            partition_id: 12,
            group_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            epoch: 2,
            start_key_hex: '10706b2d353000',
            end_key_hex: null,
          },
        ],
        metrics: {
          item_count: 500,
          total_bytes: 1048576,
          read_ops_total: 120,
          write_ops_total: 45,
          vector_queries_total: 88,
          cdc_events_pending: 7,
          captured_at_ms: 1700000000000,
        },
        created_at_ms: 1700000000000,
      },
      {
        table_id: 2,
        name: 'plain-kv',
        partition_key: { name: 'id', kind: 'String' },
        sort_key: null,
        lsi_count: 0,
        gsi_count: 0,
        secondary_indexes: [],
        vector_indexes: [],
        sparse_indexes: [],
        payload_indexes: [],
        multi_vector_indexes: [],
        ttl_attr: null,
        ttl_enabled: false,
        read_capacity_units: 0,
        write_capacity_units: 0,
        directory_epoch: 1,
        partition_count: 1,
        partitions: [
          {
            partition_id: 21,
            group_id: 'cccccccccccccccccccccccccccccccc',
            epoch: 1,
            start_key_hex: '',
            end_key_hex: null,
          },
        ],
        metrics: {
          item_count: null,
          total_bytes: null,
          read_ops_total: null,
          write_ops_total: null,
          vector_queries_total: null,
          cdc_events_pending: null,
          captured_at_ms: null,
        },
        created_at_ms: 0,
      },
    ],
  };

  const html = cluster(snapshot, { clusterSnapshot, auditLog: { head_seq: 0, entries: [] } });
  assert(html.includes('id="tables-vector-panel"'));
  assert(html.includes('embeddings-&lt;script&gt;x&lt;/script&gt;'));
  assert(!html.includes('<script>x</script>'));
  assert(html.includes('emb_&lt;img&gt;') && !html.includes('emb_<img>'));
  assert(html.includes('96.2%'));
  assert(html.includes('256 KiB'));
  assert(html.includes('420'));
  assert(html.includes('SPFresh splits / merges') && html.includes('9 / 2'));
  assert(html.includes('Hot extent bytes') && html.includes('96.0 KiB'));
  assert(html.includes('Cold LRC segment / range reads') && html.includes('128 KiB / 8.0 KiB'));
  assert(html.includes('Cold cache hit / miss') && html.includes('17 / 4'));
  assert(html.includes('RaBitQ4 FastScan queries') && html.includes('64'));
  assert(html.includes('384') && html.includes('Int8Scalar'));
  assert(html.includes('expires_at (Enabled)'));
  assert(html.includes('[-∞, 10706b2d353000)'));
  assert(html.includes('[10706b2d353000, +∞)'));
  assert(html.includes('data-cluster-op="table_split_partition"'));
  assert(html.includes('data-cluster-op="table_compact_vectors"'));
  assert(html.includes('data-pagination="Tables"'));
  assert(html.includes('id="table-query-workbench"'));
  assert(html.includes('Sparse BM25 / SPLADE indexes'));
  assert(html.includes('BM25 (k1=1.20, b=0.75)'));
  assert(html.includes('Payload inverted indexes'));
  assert(html.includes('Keyword') && html.includes('Numeric') && html.includes('Bool') && html.includes('TagSet'));
  assert(html.includes('Multi-vector (MaxSim) indexes'));
  assert(html.includes('RaBitQ4'));
  assert(html.includes('bm25') && html.includes('payload') && html.includes('maxsim'));

  const sparseFiltered = tablesPanel(clusterSnapshot, { tableFilter: 'sparse' });
  assert(sparseFiltered.includes('data-select-table="embeddings-&lt;script&gt;x&lt;/script&gt;"'));
  assert(!sparseFiltered.includes('data-select-table="plain-kv"'));

  const mvFiltered = tablesPanel(clusterSnapshot, { tableFilter: 'multivec' });
  assert(mvFiltered.includes('data-select-table="embeddings-&lt;script&gt;x&lt;/script&gt;"'));
  assert(!mvFiltered.includes('data-select-table="plain-kv"'));

  const wbPreFilterHtml = tablesPanel(clusterSnapshot, {
    workbenchMode: 'hybrid',
    workbenchResult: {
      table: 'embeddings',
      table_id: 1,
      plan: {
        execution_path: 'PayloadPreFilterExact',
        estimated_candidates: 42,
        selectivity_bps: 75,
      },
      items: [
        {
          key: { pk: { String: 'doc-<script>1</script>' }, sk: { Number: '7' } },
          score: 0.0328,
          dense_rank: 1,
          sparse_rank: 2,
          item: { tenant: { S: 'acme' }, title: { S: 'nvme <img src=x>' } },
        },
      ],
    },
  });
  assert(wbPreFilterHtml.includes('id="workbench-plan-info"'));
  assert(wbPreFilterHtml.includes('PreFilterExact'));
  assert(wbPreFilterHtml.includes('0.75% (75 bps)'));
  assert(wbPreFilterHtml.includes('doc-&lt;script&gt;1&lt;/script&gt;'));
  assert(!wbPreFilterHtml.includes('<script>1</script>'));
  assert(wbPreFilterHtml.includes('#1') && wbPreFilterHtml.includes('#2'));

  const wbPostFilterHtml = tablesPanel(clusterSnapshot, {
    workbenchMode: 'multivec',
    workbenchResult: {
      table: 'embeddings',
      table_id: 1,
      plan: {
        execution_path: 'PostFilterIvfBitmap',
        estimated_candidates: 1200,
        selectivity_bps: 4200,
      },
      items: [],
    },
  });
  assert(wbPostFilterHtml.includes('PostFilterIvfBitmap'));
  assert(wbPostFilterHtml.includes('42.00% (4,200 bps)'));

  const filteredHtml = tablesPanel(clusterSnapshot, { tableFilter: 'ttl' });
  assert(filteredHtml.includes('data-select-table="embeddings-&lt;script&gt;x&lt;/script&gt;"'));
  assert(!filteredHtml.includes('data-select-table="plain-kv"'));

  const plainHtml = tablesPanel(clusterSnapshot, { tableQuery: 'plain-kv' });
  assert(plainHtml.includes('On-demand'));
  assert(plainHtml.includes('>—<'));

  assert.deepEqual(
    buildAdminOp('table_split_partition', '', {
      table: 'embeddings',
      partition_id: 11,
      expected_epoch: 2,
    }),
    {
      action: 'table_split_partition',
      table: 'embeddings',
      partition_id: 11,
      expected_epoch: 2,
    },
  );
  assert.deepEqual(
    buildAdminOp('table_compact_vectors', '', {
      table: 'embeddings',
      index_name: 'vec_emb',
    }),
    {
      action: 'table_compact_vectors',
      table: 'embeddings',
      index_name: 'vec_emb',
    },
  );

  setLocale('ko');
  try {
    const koHtml = tablesPanel(clusterSnapshot, {
      workbenchResult: {
        plan: {
          execution_path: 'PayloadPreFilterExact',
          estimated_candidates: 10,
          selectivity_bps: 50,
        },
        items: [],
      },
    });
    assert(koHtml.includes('테이블 및 벡터 엔진'));
    assert(koHtml.includes('파티션 분할'));
    assert(koHtml.includes('벡터 컴팩션'));
    assert(koHtml.includes('TTL 및 GSI 지연'));
    assert(koHtml.includes('SPFresh 분할 / 병합'));
    assert(koHtml.includes('핫 익스텐트 크기'));
    assert(koHtml.includes('콜드 LRC 세그먼트 / 범위 읽기'));
    assert(koHtml.includes('콜드 캐시 적중 / 미스'));
    assert(koHtml.includes('RaBitQ4 FastScan 질의'));
    assert(koHtml.includes('희소 BM25 / SPLADE 인덱스'));
    assert(koHtml.includes('페이로드 역색인'));
    assert(koHtml.includes('다중 벡터 (MaxSim) 인덱스'));
    assert(koHtml.includes('벡터 및 하이브리드 질의 워크벤치'));
    assert(koHtml.includes('실행 경로'));
    assert(koHtml.includes('예상 후보 수'));
    assert(koHtml.includes('PreFilterExact (페이로드 비트맵 &lt;1% 정밀 스캔)'));
  } finally {
    setLocale('en');
  }
});

test('ErasurePolicy::Auto banner, Observability & Hooks panel, and AI Ops Autopilot panel render EN/KO, paginate, and escape XSS', async () => {
  const { cluster } = await import('../ui/app/views/cluster.mjs');
  const { setLocale } = await import('../ui/app/i18n.mjs');

  const erasureStatus = {
    policy: 'auto',
    healthy_nodes: 6,
    parity_layout: 'RS(4+2) · 4 data + 2 parity',
    node_tolerance: 2,
    active_policy_id: 'default',
    resolution: {
      tier1_replicas: 3,
      tier2_scheme: 'RS_4_2',
      single_node_disk_ec: false,
      upgrade_blocked_reason: null,
      next_upgrade_hint: 'add 4 more healthy node(s) (need 10) to upgrade from RS(4,2) to RS(8,2)',
    },
  };

  const ovHtml = overview(snapshot, { erasureStatus });
  assert(ovHtml.includes('id="erasure-auto-card"'));
  assert(ovHtml.includes('ErasurePolicy::Auto Protection'));
  assert(ovHtml.includes('RS(4+2) · 4 data + 2 parity'));
  assert(ovHtml.includes('2 concurrent fault(s)'));
  assert(ovHtml.includes('upgrade from RS(4,2) to RS(8,2)'));

  const clHtml = cluster(snapshot, { erasureStatus });
  assert(clHtml.includes('id="erasure-auto-card"'));

  const opsState = {
    telemetryWindow: '5m',
    opsTelemetry: {
      captured_at_ms: 1700000000000,
      window: '5m',
      total_nodes: 6,
      healthy_nodes: 5,
      degraded_nodes: 1,
      total_capacity_bytes: 1099511627776,
      used_capacity_bytes: 549755813888,
      total_iops: 4200,
      total_bandwidth_bps: 256000000,
      p99_latency_us: 840,
    },
    outboxEvents: Array.from({ length: 7 }, (_, i) => ({
      seq: i + 1,
      created_at_ms: 1700000000000 + i * 1000,
      event: {
        specversion: '1.0',
        id: `evt-${i + 1}`,
        source: 'gamja-controller',
        type: i === 0 ? 'io.gamja.xss.<script>alert(1)</script>' : 'io.gamja.node.state_changed',
        time_ms: 1700000000000 + i * 1000,
        subject: `node-0${i + 1}`,
        severity: i === 0 ? 'critical' : 'warning',
        data: { summary: `event-summary-${i + 1}` },
      },
    })),
    hooksList: [
      {
        id: 'slack-ops',
        name: 'Ops <img src=x> Slack',
        preset: 'slack',
        url: 'https://hooks.slack.com/services/T00/B00/XX',
        secret_masked: '****1234',
        enabled: true,
      },
    ],
    hookDlq: [
      {
        entry_id: 'dlq-001',
        hook_id: 'slack-ops',
        attempts: 3,
        last_error: 'HTTP 502 upstream',
        event: { type: 'io.gamja.disk.io_slow' },
      },
    ],
    autopilotStatus: {
      configured: true,
      mode: 'enabled',
      provider: 'openrouter',
      fast_model: 'google/gemini-2.5-flash',
      deep_model: 'anthropic/claude-sonnet-4',
      coalesce_window_secs: 60,
      incidents: [
        {
          incident_id: 'inc-000001',
          cluster: 'prod-kr',
          zone: 'az-a',
          subject: 'node-01',
          alert_count: 4,
          suppressed_duplicates: 3,
          max_severity: 'critical',
          latest_summary: 'NVMe tail latency spike',
        },
      ],
      cards: [
        {
          card_id: 'card-000001',
          incident_id: 'inc-000001',
          action_name: 'DecommissionNode',
          blast_radius: 'Permanent node removal for <script>node-01</script>',
          rollback_hint: 'Re-join node-01 with fresh join token',
          evidence_summary: 'nvme0 p99 > 250ms',
          status: 'pending',
          created_at_ms: 1700000000000,
        },
      ],
      pending_count: 1,
      audit_head_hash: 'abcdef0123456789abcdef0123456789',
      chain_valid: true,
      audit_entries: [
        {
          seq: 1,
          timestamp_ms: 1700000000000,
          actor: 'autopilot:google/gemini-2.5-flash',
          tier: 'tier2_human_approval_required',
          action: 'DecommissionNode',
          status: 'blocked_requires_human_approval',
          entry_hash: 'abcdef0123456789abcdef0123456789',
        },
      ],
    },
    autopilotAnswer: {
      model_used: 'google/gemini-2.5-flash',
      escalated_to_deep: true,
      steps_taken: 3,
      answer: 'Root cause isolated to NVMe queue depth saturation on node-01.',
      scrub_report: { total_redactions: 2 },
    },
  };

  const actHtml = activity(snapshot, opsState);
  assert(actHtml.includes('id="ops-observability-panel"'));
  assert(actHtml.includes('data-telemetry-window="5m" class="active"'));
  assert(actHtml.includes('4,200'));
  assert(actHtml.includes('840 µs'));
  assert(actHtml.includes('data-pagination="OutboxEvents"'));
  assert(actHtml.includes('data-hook-test="slack-ops"'));
  assert(actHtml.includes('data-hook-dlq-replay="dlq-001"'));
  for (const preset of ['Webhook', 'Slack', 'Discord', 'Teams', 'PagerDuty', 'Opsgenie']) {
    assert(actHtml.includes(preset), `missing hook preset ${preset}`);
  }
  assert(!actHtml.includes('<script>alert(1)</script>'));
  assert(!actHtml.includes('<img src=x>'));
  assert(!actHtml.includes('<script>node-01</script>'));

  assert(actHtml.includes('id="autopilot-panel"'));
  assert(!actHtml.includes('id="autopilot-standalone-notice"'));
  assert(actHtml.includes('id="autopilot-ask-form"'));
  assert(actHtml.includes('id="autopilot-answer-box"'));
  assert(actHtml.includes('inc-000001'));
  assert(actHtml.includes('3 suppressed'));
  assert(actHtml.includes('data-approval-card="card-000001"'));
  assert(actHtml.includes('data-autopilot-approve="card-000001"'));
  assert(actHtml.includes('data-autopilot-reject="card-000001"'));
  assert(actHtml.includes('Re-join node-01 with fresh join token'));
  assert(actHtml.includes('Verified'));

  const standaloneUnconfiguredAct = activity(snapshot, {
    autopilotStatus: {
      enabled: false,
      configured: false,
      standalone: true,
      mode: 'disabled',
      reason: 'Standalone gamja-autopilot service not configured (set GAMJA_AUTOPILOT_URL)',
    },
  });
  assert(standaloneUnconfiguredAct.includes('id="autopilot-standalone-notice"'));
  assert(standaloneUnconfiguredAct.includes('GAMJA_AUTOPILOT_URL'));
  assert(standaloneUnconfiguredAct.includes('id="autopilot-ask-submit" type="submit" class="button primary" disabled'));

  const connectedLlmOffAct = activity(snapshot, {
    autopilotStatus: {
      configured: false,
      mode: 'disabled',
      fast_model: 'qwen2.5-7b',
      deep_model: 'qwen2.5-32b',
    },
  });
  assert(!connectedLlmOffAct.includes('id="autopilot-standalone-notice"'));
  assert(connectedLlmOffAct.includes('Connected to gamja-autopilot'));
  assert(connectedLlmOffAct.includes('qwen2.5-7b → qwen2.5-32b'));

  setLocale('ko');
  try {
    const koOv = overview(snapshot, { erasureStatus });
    assert(koOv.includes('ErasurePolicy::Auto 보호 정책'));
    assert(koOv.includes('2 개 동시 장애 허용'));
    const koAct = activity(snapshot, opsState);
    assert(koAct.includes('실시간 텔레메트리 롤업'));
    assert(koAct.includes('CloudEvents 스트림 및 아웃박스'));
    assert(koAct.includes('네이티브 알림 훅'));
    assert(koAct.includes('AI Ops 오토파일럿'));
    assert(koAct.includes('인간 승인 대기열 (Tier-2 게이트)'));
    assert(koAct.includes('오토파일럿 BLAKE3 감사 추적'));
    assert(koAct.includes('테스트 전송'));
    assert(koAct.includes('재전송'));
    const koUnconfigured = activity(snapshot, {
      autopilotStatus: { enabled: false, configured: false, standalone: true, mode: 'disabled' },
    });
    assert(koUnconfigured.includes('독립 gamja-autopilot 미구성'));
    assert(koUnconfigured.includes('GAMJA_AUTOPILOT_URL'));
    const koConnectedOff = activity(snapshot, {
      autopilotStatus: {
        configured: false,
        mode: 'disabled',
        fast_model: 'qwen2.5-7b',
        deep_model: 'qwen2.5-32b',
      },
    });
    assert(koConnectedOff.includes('gamja-autopilot 연결됨'));
  } finally {
    setLocale('en');
  }
});
