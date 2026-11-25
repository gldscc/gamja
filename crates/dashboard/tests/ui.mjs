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
        assert(!/[\uac00-\ud7af]/.test(source), `${path.pathname}: unexpected Korean UI text`);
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
  assert(!operationFields(s, 'join').includes('<option'));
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
  const { pageWindow, pagination } = await import('../ui/app/controls/pagination.mjs');
  assert.deepEqual(pageWindow(41, 3), { page: 3, pages: 3, start: 40, end: 41, total: 41 });
  assert.equal(pageWindow(2, 99).page, 1);
  assert.equal(pageWindow(100, -1).page, 1);
  assert.equal(pageWindow(100, NaN).page, 1);
  assert.equal(pagination('Buckets', pageWindow(20, 1)), '');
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
  assert(!buckets(names, 'bucket-40', 99).includes('pagination-position'));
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
