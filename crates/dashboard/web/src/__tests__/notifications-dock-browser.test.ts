// @vitest-environment node
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { createServer, type Plugin, type ViteDevServer } from 'vite';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SAMPLE_PRESCRIPTIONS } from './fixtures';

const WEB_ROOT = resolve(__dirname, '../..');
const HARNESS_HTML_PATH = '/__dock_layout_harness.html';
const HARNESS_MODULE_ID = '/@dock-layout-harness.tsx';
const HARNESS_VIRTUAL_ID = resolve(__dirname, '__dock-layout-harness.virtual.tsx');

interface RectBox {
  top: number;
  right: number;
  bottom: number;
  left: number;
  width: number;
  height: number;
}

interface ControlSnapshot {
  rect: RectBox;
  hitOk: boolean;
  hitTag: string | null;
}

interface CardSnapshot {
  id: string;
  title: string;
  rect: RectBox;
  visibleAttr: string | null;
  timerPlayState: string | null;
  hitOk: boolean;
}

interface LayoutSnapshot {
  viewport: { width: number; height: number };
  dock: {
    rect: RectBox;
    footprint: string | null;
    state: string | null;
    dismissAll: ControlSnapshot | null;
    listRect: RectBox | null;
    listScrollHeight: number;
    listClientHeight: number;
    listScrollTop: number;
    cards: CardSnapshot[];
  };
  launcher: ControlSnapshot | null;
  panel: {
    rect: RectBox;
    state: string | null;
    controls: {
      close: ControlSnapshot;
      analyze: ControlSnapshot;
      tier2Mode: ControlSnapshot;
      prescriptionsToggle: ControlSnapshot;
      askInput: ControlSnapshot;
      askSubmit: ControlSnapshot;
    };
    prescriptionsList: {
      rect: RectBox;
      scrollHeight: number;
      clientHeight: number;
      itemCount: number;
    } | null;
    messages: {
      rect: RectBox;
      scrollHeight: number;
      clientHeight: number;
    };
    chips: {
      rect: RectBox;
      visible: boolean;
      count: number;
    } | null;
  } | null;
}

function findChromiumBinary(): string {
  const candidates = [
    process.env.CHROME_BIN,
    process.env.CHROMIUM_BIN,
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
  ].filter((value): value is string => Boolean(value));

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `No Chromium/Chrome binary found for browser-layout regression tests (checked: ${candidates.join(', ')}). Set CHROME_BIN to a Chromium executable.`,
  );
}

function createHarnessPlugin(): Plugin {
  const prescriptionsPayload = JSON.stringify({
    prescriptions: SAMPLE_PRESCRIPTIONS,
    total: SAMPLE_PRESCRIPTIONS.length,
  });
  const askPayload = JSON.stringify({
    configured: true,
    mode: 'enabled',
    answer:
      'Cluster quorum is healthy across 3 nodes. Pending tier-2 decommission card card-001 awaits review.',
    model_used: 'gpt-4o-mini',
    escalated_to_deep: false,
    steps_taken: 1,
    audit_seq: 42,
    decision_status: 'advisory',
    suggested_prompts: [
      'Check cluster health and quorum status',
      'Inspect pending prescriptions',
      'Summarize recent scrub metrics',
    ],
  });
  const markSvg =
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16"><rect width="16" height="16" rx="3" fill="#ffffff"/></svg>';

  const harnessEntrySource = `
import * as React from 'react';
import { createRoot } from 'react-dom/client';
import '@/styles/globals.css';
import { PilotWidget } from '@/components/pilot/PilotWidget';
import {
  DOCK_CLASS,
  NotificationProvider,
  useNotifications,
} from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { CONFIGURED_AUTOPILOT_STATUS } from '@/__tests__/fixtures';

function rectOf(el) {
  const r = el.getBoundingClientRect();
  return {
    top: r.top,
    right: r.right,
    bottom: r.bottom,
    left: r.left,
    width: r.width,
    height: r.height,
  };
}

function hitCheck(el) {
  const r = el.getBoundingClientRect();
  if (r.width <= 0 || r.height <= 0) {
    return { rect: rectOf(el), hitOk: false, hitTag: null };
  }
  const cx = r.left + r.width / 2;
  const cy = r.top + r.height / 2;
  const hit = document.elementFromPoint(cx, cy);
  const hitOk = Boolean(hit && (hit === el || el.contains(hit) || hit.contains(el)));
  return {
    rect: rectOf(el),
    hitOk,
    hitTag: hit ? hit.tagName.toLowerCase() + (hit.getAttribute('aria-label') ? '[' + hit.getAttribute('aria-label') + ']' : '') : null,
  };
}

function waitFrames(count = 2) {
  return new Promise((resolve) => {
    let remaining = count;
    const step = () => {
      remaining -= 1;
      if (remaining <= 0) {
        resolve();
      } else {
        requestAnimationFrame(step);
      }
    };
    requestAnimationFrame(step);
  });
}

async function waitSettled() {
  await waitFrames(2);
  const entrance = document
    .getAnimations()
    .filter((anim) => anim.animationName !== 'notify-countdown' && anim.playState === 'running');
  if (entrance.length > 0) {
    await Promise.allSettled(entrance.map((anim) => anim.finished));
  }
  await waitFrames(2);
}

function HarnessApp() {
  const [open, setOpen] = React.useState(true);
  const [resetEpoch, setResetEpoch] = React.useState(0);
  const notifications = useNotifications();

  React.useEffect(() => {
    window.__dockHarness = {
      async setOpen(nextOpen) {
        setOpen(nextOpen);
        await waitSettled();
      },
      async notify(input) {
        notifications.notify(input);
        await waitSettled();
      },
      async toast(title, tone) {
        notifications.toast(title, tone);
        await waitSettled();
      },
      async dismiss(idOrKey) {
        notifications.dismiss(idOrKey);
        await waitSettled();
      },
      async dismissAll() {
        notifications.dismissAll();
        await waitSettled();
      },
      async scrollNotifications(top) {
        const list = document.querySelector('.' + DOCK_CLASS.notificationsList);
        if (list) {
          list.scrollTop = top;
        }
        await waitFrames(3);
      },
      async submitSamplePrompt() {
        const panel = document.querySelector('section[aria-label="AI Ops pilot"]');
        if (!panel) return;
        const input = panel.querySelector('input[aria-label="Ask Pilot"]');
        const form = input?.closest('form');
        if (!input || !form) return;
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
        setter?.call(input, 'Check cluster quorum status');
        input.dispatchEvent(new Event('input', { bubbles: true }));
        await waitFrames(2);
        form.requestSubmit();
        await waitSettled();
      },
      async reset(nextOpen = true) {
        notifications.dismissAll();
        setOpen(nextOpen);
        setResetEpoch((n) => n + 1);
        await waitSettled();
      },
      async waitForLayout() {
        await waitSettled();
      },
      measure() {
        const dock = document.querySelector('section[aria-label="Notifications"]');
        if (!dock) throw new Error('Notifications dock not mounted');
        const list = dock.querySelector('.' + DOCK_CLASS.notificationsList);
        const dismissBtn = Array.from(dock.querySelectorAll('button')).find(
          (btn) => btn.textContent?.trim() === 'Dismiss all',
        );
        const cards = Array.from(dock.querySelectorAll('[data-notify-id]')).map((card) => {
          const timer = card.querySelector('[data-testid="notify-timer"]');
          const titleEl = card.querySelector('[title]');
          return {
            id: card.getAttribute('data-notify-id') ?? '',
            title: titleEl?.getAttribute('title') ?? card.textContent?.trim() ?? '',
            rect: rectOf(card),
            visibleAttr: card.getAttribute('data-notify-visible'),
            timerPlayState: timer ? getComputedStyle(timer).animationPlayState : null,
            hitOk: hitCheck(card).hitOk,
          };
        });

        const launcherBtn = document.querySelector('button[aria-label="Open Pilot"]');
        const panelEl = document.querySelector('section[aria-label="AI Ops pilot"]');

        let panel = null;
        if (panelEl) {
          const closeBtn = panelEl.querySelector('button[aria-label="Close Pilot"]');
          const analyzeBtn = Array.from(panelEl.querySelectorAll('button')).find(
            (btn) => btn.textContent?.trim() === 'Analyze',
          );
          const tier2Mode = panelEl.querySelector('button[aria-label="Decision AI Tier-2 Mode"]');
          const prescriptionsToggle = panelEl.querySelector('.' + DOCK_CLASS.panelPrescriptionsToggle);
          const prescriptionsListEl = panelEl.querySelector('.' + DOCK_CLASS.panelPrescriptions);
          const messagesEl = panelEl.querySelector('.' + DOCK_CLASS.panelMessages);
          const chipsEl = panelEl.querySelector('.' + DOCK_CLASS.panelChips);
          const askInput = panelEl.querySelector('input[aria-label="Ask Pilot"]');
          const askSubmit = panelEl.querySelector('button[aria-label="Ask Pilot"]');
          if (!closeBtn || !analyzeBtn || !tier2Mode || !prescriptionsToggle || !messagesEl || !askInput || !askSubmit) {
            throw new Error('Expected Pilot panel controls were not rendered');
          }

          panel = {
            rect: rectOf(panelEl),
            state: panelEl.getAttribute('data-dock-notifications'),
            controls: {
              close: hitCheck(closeBtn),
              analyze: hitCheck(analyzeBtn),
              tier2Mode: hitCheck(tier2Mode),
              prescriptionsToggle: hitCheck(prescriptionsToggle),
              askInput: hitCheck(askInput),
              askSubmit: hitCheck(askSubmit),
            },
            prescriptionsList: prescriptionsListEl
              ? {
                  rect: rectOf(prescriptionsListEl),
                  scrollHeight: prescriptionsListEl.scrollHeight,
                  clientHeight: prescriptionsListEl.clientHeight,
                  itemCount: prescriptionsListEl.querySelectorAll('article').length,
                }
              : null,
            messages: {
              rect: rectOf(messagesEl),
              scrollHeight: messagesEl.scrollHeight,
              clientHeight: messagesEl.clientHeight,
            },
            chips: chipsEl
              ? {
                  rect: rectOf(chipsEl),
                  visible: getComputedStyle(chipsEl).display !== 'none',
                  count: chipsEl.querySelectorAll('button').length,
                }
              : null,
          };
        }

        return {
          viewport: { width: window.innerWidth, height: window.innerHeight },
          dock: {
            rect: rectOf(dock),
            footprint: dock.getAttribute('data-dock'),
            state: dock.getAttribute('data-dock-notifications'),
            dismissAll: dismissBtn ? hitCheck(dismissBtn) : null,
            listRect: list ? rectOf(list) : null,
            listScrollHeight: list ? list.scrollHeight : 0,
            listClientHeight: list ? list.clientHeight : 0,
            listScrollTop: list ? list.scrollTop : 0,
            cards,
          },
          launcher: launcherBtn ? hitCheck(launcherBtn) : null,
          panel,
        };
      },
    };
  }, [notifications]);

  return (
    <main className="min-h-screen bg-canvas p-4 text-ink">
      <h1 className="text-sm font-semibold">Dock layout harness</h1>
      <PilotWidget
        key={resetEpoch}
        workspace="admin"
        isAdmin
        autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
        activeViewLabel="Overview"
        attachedTarget={{ kind: 'micro_store', id: 'device-00', summary: 'Micro-Store device-00' }}
        open={open}
        onOpenChange={setOpen}
        onClearAttachedTarget={() => {}}
        onAfterAction={() => {}}
        csrfToken="csrf-browser-test"
        locale="en"
      />
    </main>
  );
}

createRoot(document.getElementById('root')).render(
  <TooltipProvider>
    <NotificationProvider>
      <HarnessApp />
    </NotificationProvider>
  </TooltipProvider>,
);
`;

  return {
    name: 'gamja-dock-browser-harness',
    resolveId(id) {
      if (id === HARNESS_MODULE_ID) {
        return HARNESS_VIRTUAL_ID;
      }
      return null;
    },
    load(id) {
      if (id === HARNESS_VIRTUAL_ID) {
        return harnessEntrySource;
      }
      return null;
    },
    configureServer(server) {
      type DevReq = { url?: string };
      type DevRes = {
        statusCode: number;
        setHeader(name: string, value: string): void;
        end(body: string): void;
      };
      server.middlewares.use(async (req, res, next) => {
        const devReq = req as unknown as DevReq;
        const devRes = res as unknown as DevRes;
        const cleanUrl = (devReq.url ?? '').split('?')[0];
        if (cleanUrl === HARNESS_HTML_PATH) {
          const rawHtml = `<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" /></head><body><div id="root"></div><script type="module" src="${HARNESS_MODULE_ID}"></script></body></html>`;
          const html = await server.transformIndexHtml(HARNESS_HTML_PATH, rawHtml);
          devRes.statusCode = 200;
          devRes.setHeader('content-type', 'text/html; charset=utf-8');
          devRes.end(html);
          return;
        }
        if (cleanUrl === '/console/api/autopilot/prescriptions') {
          devRes.statusCode = 200;
          devRes.setHeader('content-type', 'application/json');
          devRes.end(prescriptionsPayload);
          return;
        }
        if (cleanUrl === '/console/api/autopilot/ask') {
          devRes.statusCode = 200;
          devRes.setHeader('content-type', 'application/json');
          devRes.end(askPayload);
          return;
        }
        if (cleanUrl === '/console/assets/brand/mark-inverse.svg') {
          devRes.statusCode = 200;
          devRes.setHeader('content-type', 'image/svg+xml');
          devRes.end(markSvg);
          return;
        }
        next();
      });
    },
  };
}

class HeadlessChromeSession {
  private readonly chrome: ChildProcess;
  private readonly closed: Promise<void>;
  private readonly ws: WebSocket;
  private readonly userDataDir: string;
  private sessionId = '';
  private nextCommandId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();
  private readonly eventListeners = new Map<string, Array<(params: unknown) => void>>();
  private readonly pageErrors: string[] = [];

  private constructor(
    chrome: ChildProcess,
    closed: Promise<void>,
    ws: WebSocket,
    userDataDir: string,
  ) {
    this.chrome = chrome;
    this.closed = closed;
    this.ws = ws;
    this.userDataDir = userDataDir;

    ws.addEventListener('message', (event) => {
      const payload = JSON.parse(String(event.data)) as {
        id?: number;
        method?: string;
        params?: unknown;
        result?: unknown;
        error?: { message: string };
      };
      if (typeof payload.id === 'number') {
        const waiter = this.pending.get(payload.id);
        if (!waiter) return;
        this.pending.delete(payload.id);
        if (payload.error) {
          waiter.reject(new Error(payload.error.message));
        } else {
          waiter.resolve(payload.result);
        }
        return;
      }
      if (payload.method === 'Runtime.exceptionThrown') {
        const details = (
          payload.params as {
            exceptionDetails?: { text?: string; exception?: { description?: string } };
          }
        )?.exceptionDetails;
        this.pageErrors.push(details?.exception?.description ?? details?.text ?? 'Unknown page error');
      }
      if (payload.method) {
        const listeners = this.eventListeners.get(payload.method);
        if (!listeners) return;
        for (const listener of listeners) {
          listener(payload.params);
        }
      }
    });
  }

  static async launch(url: string): Promise<HeadlessChromeSession> {
    const binary = findChromiumBinary();
    const userDataDir = mkdtempSync(join(tmpdir(), 'gamja-dock-chrome-'));
    const chrome = spawn(
      binary,
      [
        '--headless=new',
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-gpu',
        '--disable-breakpad',
        '--disable-background-timer-throttling',
        '--disable-renderer-backgrounding',
        '--disable-extensions',
        '--no-first-run',
        '--no-default-browser-check',
        '--remote-debugging-port=0',
        `--user-data-dir=${userDataDir}`,
        'about:blank',
      ],
      // Give this disposable browser and its helpers a test-owned process group.
      { detached: true, stdio: ['ignore', 'ignore', 'pipe'] },
    );
    // Observe close from spawn: unlike exit, it also waits for the stdio pipes to close.
    const closed = new Promise<void>((resolveClose) => chrome.once('close', () => resolveClose()));

    const wsUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let stderrText = '';
      const timer = setTimeout(() => {
        rejectUrl(new Error(`Timed out waiting for Chrome DevTools endpoint.\n${stderrText}`));
      }, 15_000);

      chrome.once('error', (err) => {
        clearTimeout(timer);
        rejectUrl(err instanceof Error ? err : new Error(String(err)));
      });
      chrome.once('exit', (code) => {
        clearTimeout(timer);
        rejectUrl(new Error(`Chrome exited prematurely (code ${String(code)}).\n${stderrText}`));
      });
      chrome.stderr?.on('data', (chunk) => {
        stderrText += chunk.toString('utf8');
        const match = stderrText.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (match?.[1]) {
          clearTimeout(timer);
          resolveUrl(match[1]);
        }
      });
    });

    const ws = await new Promise<WebSocket>((resolveWs, rejectWs) => {
      const socket = new WebSocket(wsUrl);
      socket.addEventListener('open', () => resolveWs(socket), { once: true });
      socket.addEventListener(
        'error',
        () => rejectWs(new Error(`Failed to open Chrome DevTools WebSocket at ${wsUrl}`)),
        { once: true },
      );
    });

    const session = new HeadlessChromeSession(chrome, closed, ws, userDataDir);
    const { targetId } = (await session.send('Target.createTarget', { url: 'about:blank' })) as {
      targetId: string;
    };
    const { sessionId } = (await session.send('Target.attachToTarget', {
      targetId,
      flatten: true,
    })) as { sessionId: string };
    session.sessionId = sessionId;

    await session.sendToPage('Page.enable');
    await session.sendToPage('Runtime.enable');
    await session.setViewport(1280, 800);

    const loaded = session.waitForEvent('Page.loadEventFired', 20_000);
    await session.sendToPage('Page.navigate', { url });
    await loaded;

    try {
      await session.evaluate(`
        new Promise((resolve, reject) => {
          const started = Date.now();
          const check = () => {
            if (window.__dockHarness) {
              window.__dockHarness.waitForLayout().then(resolve, reject);
              return;
            }
            if (Date.now() - started > 15000) {
              reject(new Error('Timed out waiting for __dockHarness to mount'));
              return;
            }
            setTimeout(check, 25);
          };
          check();
        })
      `);
    } catch (err) {
      const pageErrorText = session.pageErrors.length
        ? `\nBrowser exceptions:\n${session.pageErrors.join('\n')}`
        : '';
      await session.close();
      throw new Error(`${err instanceof Error ? err.message : String(err)}${pageErrorText}`);
    }

    return session;
  }

  private waitForEvent(method: string, timeoutMs: number): Promise<unknown> {
    return new Promise((resolveEvent, rejectEvent) => {
      const timer = setTimeout(() => {
        rejectEvent(new Error(`Timed out waiting for CDP event ${method}`));
      }, timeoutMs);
      const list = this.eventListeners.get(method) ?? [];
      const handler = (params: unknown) => {
        clearTimeout(timer);
        const remaining = (this.eventListeners.get(method) ?? []).filter((fn) => fn !== handler);
        this.eventListeners.set(method, remaining);
        resolveEvent(params);
      };
      list.push(handler);
      this.eventListeners.set(method, list);
    });
  }

  private send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<unknown> {
    const id = this.nextCommandId++;
    const body: Record<string, unknown> = { id, method, params };
    if (sessionId) {
      body.sessionId = sessionId;
    }
    return new Promise((resolveCmd, rejectCmd) => {
      this.pending.set(id, { resolve: resolveCmd, reject: rejectCmd });
      this.ws.send(JSON.stringify(body));
    });
  }

  private sendToPage(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    return this.send(method, params, this.sessionId);
  }

  async setViewport(width: number, height: number): Promise<void> {
    await this.sendToPage('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: width < 500,
    });
    await this.evaluate('window.__dockHarness ? window.__dockHarness.waitForLayout() : Promise.resolve()');
  }

  async evaluate<T>(expression: string): Promise<T> {
    const result = (await this.sendToPage('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    })) as {
      result?: { value?: T };
      exceptionDetails?: { text: string; exception?: { description?: string } };
    };
    if (result.exceptionDetails) {
      throw new Error(
        result.exceptionDetails.exception?.description ?? result.exceptionDetails.text,
      );
    }
    return result.result?.value as T;
  }

  async close(): Promise<void> {
    for (const waiter of this.pending.values()) {
      waiter.reject(new Error('Chrome session closed'));
    }
    this.pending.clear();
    if (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING) {
      this.ws.close();
    }
    const pid = this.chrome.pid;
    if (pid === undefined) {
      throw new Error('Chrome process group was not started');
    }
    // No profile state needs to survive this test. Stop the entire group, not just
    // Chrome's parent process, so helpers cannot keep writing during removal.
    try {
      process.kill(-pid, 'SIGKILL');
    } catch (err) {
      // A group that already exited needs no signal; all other failures are fatal.
      if (!(err instanceof Error && 'code' in err && err.code === 'ESRCH')) {
        throw err;
      }
    }
    await this.closed;
    // Allow bounded retries for filesystem activity already in flight at shutdown.
    rmSync(this.userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

function expectInside(child: RectBox, parent: RectBox, label: string, tolerance = 1) {
  expect(child.width, `${label} width`).toBeGreaterThan(0);
  expect(child.height, `${label} height`).toBeGreaterThan(0);
  expect(child.left, `${label} left inside parent`).toBeGreaterThanOrEqual(parent.left - tolerance);
  expect(child.right, `${label} right inside parent`).toBeLessThanOrEqual(parent.right + tolerance);
  expect(child.top, `${label} top inside parent`).toBeGreaterThanOrEqual(parent.top - tolerance);
  expect(child.bottom, `${label} bottom inside parent`).toBeLessThanOrEqual(
    parent.bottom + tolerance,
  );
}

function expectInsideViewport(box: RectBox, vw: number, vh: number, label: string) {
  expectInside(box, { top: 0, left: 0, right: vw, bottom: vh, width: vw, height: vh }, label);
}

function expectPanelControlsUsable(snapshot: LayoutSnapshot, label: string) {
  const { panel, viewport } = snapshot;
  expect(panel, `${label}: panel mounted`).not.toBeNull();
  if (!panel) return;

  expectInsideViewport(panel.rect, viewport.width, viewport.height, `${label}: panel`);
  const entries = Object.entries(panel.controls) as Array<[string, ControlSnapshot]>;
  for (const [name, control] of entries) {
    expectInside(control.rect, panel.rect, `${label}: control.${name}`);
    expect(control.hitOk, `${label}: control.${name} hit-test (hit=${control.hitTag})`).toBe(true);
  }
  expectInside(panel.messages.rect, panel.rect, `${label}: messages`);
  expect(panel.messages.clientHeight, `${label}: messages visible height`).toBeGreaterThanOrEqual(24);
  expect(panel.prescriptionsList, `${label}: populated prescriptions list`).not.toBeNull();
  if (panel.prescriptionsList) {
    expect(panel.prescriptionsList.itemCount, `${label}: populated prescriptions`).toBeGreaterThan(
      0,
    );
    expectInside(panel.prescriptionsList.rect, panel.rect, `${label}: prescriptionsList`);
  }
  if (panel.chips?.visible) {
    expect(panel.chips.count, `${label}: suggested chips`).toBeGreaterThan(0);
    expectInside(panel.chips.rect, panel.rect, `${label}: suggested chips`);
  }
}

describe('Notification dock & Pilot rendered browser layout (#1327)', () => {
  let server: ViteDevServer;
  let browser: HeadlessChromeSession;

  beforeAll(async () => {
    server = await createServer({
      root: WEB_ROOT,
      configFile: false,
      logLevel: 'silent',
      plugins: [react(), tailwindcss(), createHarnessPlugin()],
      resolve: {
        alias: {
          '@': resolve(WEB_ROOT, 'src'),
          'react-style-singleton': resolve(WEB_ROOT, 'src/lib/csp-style-singleton.ts'),
        },
      },
      server: {
        host: '127.0.0.1',
        port: 0,
        strictPort: false,
      },
    });
    await server.listen();
    const resolvedUrl = server.resolvedUrls?.local[0];
    if (!resolvedUrl) {
      throw new Error('Vite test server failed to bind a local URL');
    }
    browser = await HeadlessChromeSession.launch(`${resolvedUrl.replace(/\/$/, '')}${HARNESS_HTML_PATH}`);
  }, 30_000);

  afterAll(async () => {
    await browser?.close();
    await server?.close();
  });

  it.each([
    [360, 420],
    [360, 480],
    [375, 667],
    [390, 480],
    [900, 420],
    [1023, 480],
  ])(
    'keeps compact open panel controls unclipped and strictly separated from single/multiple notifications at %ix%i',
    async (vw, vh) => {
      await browser.setViewport(vw, vh);
      await browser.evaluate('window.__dockHarness.reset(true)');
      await browser.evaluate('window.__dockHarness.submitSamplePrompt()');

      const idle = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      expect(idle.dock.footprint).toBe('panel');
      expect(idle.dock.state).toBe('idle');
      expect(idle.panel?.state).toBe('idle');
      expectPanelControlsUsable(idle, `${vw}x${vh} idle`);

      // Single notification active on compact screen.
      await browser.evaluate(`window.__dockHarness.toast('Node drain started', 'success')`);
      const single = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      expect(single.dock.state).toBe('active');
      expect(single.panel?.state).toBe('active');
      expectInsideViewport(single.dock.rect, vw, vh, `${vw}x${vh} single dock`);
      expect(single.dock.rect.bottom).toBeLessThanOrEqual((single.panel?.rect.top ?? 0) - 10);
      expect(single.dock.cards).toHaveLength(1);
      expect(single.dock.cards[0]?.hitOk).toBe(true);
      expectPanelControlsUsable(single, `${vw}x${vh} single notification`);

      // Multiple notifications including persistent detailed error + transient feedback.
      await browser.evaluate(`(async () => {
        await window.__dockHarness.notify({
          tone: 'error',
          title: 'Lost connection to the cluster',
          detail: 'The service is busy or temporarily unavailable while quorum re-elects a leader.',
          persist: true,
        });
        await window.__dockHarness.notify({
          tone: 'warning',
          title: 'Scrub deferred while recovery completes',
          persist: true,
        });
        await window.__dockHarness.toast('Policy saved', 'success');
      })()`);
      const multi = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      expectInsideViewport(multi.dock.rect, vw, vh, `${vw}x${vh} multi dock`);
      expect(multi.dock.rect.bottom).toBeLessThanOrEqual((multi.panel?.rect.top ?? 0) - 10);
      expect(multi.dock.dismissAll).not.toBeNull();
      if (multi.dock.dismissAll && multi.dock.listRect) {
        expectInside(multi.dock.dismissAll.rect, multi.dock.rect, `${vw}x${vh} dismiss all`);
        expect(multi.dock.dismissAll.hitOk).toBe(true);
        expect(multi.dock.dismissAll.rect.bottom).toBeLessThanOrEqual(multi.dock.listRect.top + 1);
        expectInside(multi.dock.listRect, multi.dock.rect, `${vw}x${vh} notifications list`);
      }
      expectPanelControlsUsable(multi, `${vw}x${vh} multi notifications`);
    },
    20_000,
  );

  it(
    'keeps newly arriving transient notifications visible and pauses off-viewport countdowns on compact open panel (900x420)',
    async () => {
      await browser.setViewport(900, 420);
      await browser.evaluate('window.__dockHarness.reset(true)');

      // Fill the compact notification band with a detailed persistent card.
      await browser.evaluate(`window.__dockHarness.notify({
        key: 'cluster-sync',
        tone: 'error',
        title: 'Lost connection to the cluster',
        detail: 'The service is busy or temporarily unavailable. Retrying with exponential backoff while quorum stabilizes.',
        persist: true,
      })`);
      // Push a transient toast after the persistent error.
      await browser.evaluate(`window.__dockHarness.toast('Policy saved', 'success')`);

      const afterToast = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      expect(afterToast.dock.listRect).not.toBeNull();
      expect(afterToast.dock.dismissAll?.hitOk).toBe(true);
      expect(afterToast.dock.listScrollHeight).toBeGreaterThan(afterToast.dock.listClientHeight);

      const persistentCard = afterToast.dock.cards.find((c) =>
        c.title.includes('Lost connection to the cluster'),
      );
      const savedCard = afterToast.dock.cards.find((c) => c.title === 'Policy saved');
      expect(persistentCard).toBeDefined();
      expect(savedCard).toBeDefined();

      // Newly arrived transient toast must already be visible inside the scroll viewport and running its timer.
      if (afterToast.dock.listRect && savedCard) {
        expectInside(savedCard.rect, afterToast.dock.listRect, 'incoming Policy saved toast', 2);
        expect(savedCard.hitOk).toBe(true);
        expect(savedCard.visibleAttr).toBe('true');
        expect(savedCard.timerPlayState).toBe('running');
      }

      // Older persistent notice remains reachable by scrolling up, while Dismiss all stays pinned.
      await browser.evaluate('window.__dockHarness.scrollNotifications(0)');
      const scrolledTop = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      const persistentAtTop = scrolledTop.dock.cards.find((c) =>
        c.title.includes('Lost connection to the cluster'),
      );
      const savedWhenScrolledAway = scrolledTop.dock.cards.find((c) => c.title === 'Policy saved');
      expect(scrolledTop.dock.dismissAll?.hitOk).toBe(true);
      expect(persistentAtTop?.rect.top).toBeGreaterThanOrEqual(
        (scrolledTop.dock.listRect?.top ?? 0) - 2,
      );
      // While scrolled out of view, the transient toast pauses its countdown instead of expiring unseen.
      expect(savedWhenScrolledAway?.visibleAttr).toBe('false');
      expect(savedWhenScrolledAway?.timerPlayState).toBe('paused');

      // Pushing newer transient feedback reveals the newest toast and pauses out-of-view transient items.
      await browser.evaluate(`(async () => {
        await window.__dockHarness.toast('Bucket versioning enabled', 'info');
        await window.__dockHarness.toast('Lifecycle rule applied', 'success');
      })()`);
      const stacked = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      const newest = stacked.dock.cards.find((c) => c.title === 'Lifecycle rule applied');
      const olderTransient = stacked.dock.cards.find((c) => c.title === 'Policy saved');
      if (stacked.dock.listRect && newest) {
        expectInside(newest.rect, stacked.dock.listRect, 'newest transient toast', 2);
        expect(newest.hitOk).toBe(true);
        expect(newest.visibleAttr).toBe('true');
        expect(newest.timerPlayState).toBe('running');
      }
      expect(olderTransient?.visibleAttr).toBe('false');
      expect(olderTransient?.timerPlayState).toBe('paused');

      // Dismissing newer cards brings the older transient card back into view and resumes its timer.
      await browser.evaluate(`(async () => {
        const snapshot = window.__dockHarness.measure();
        for (const card of snapshot.dock.cards) {
          if (card.title === 'Lifecycle rule applied' || card.title === 'Bucket versioning enabled') {
            await window.__dockHarness.dismiss(card.id);
          }
        }
      })()`);
      const resumed = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      const resumedSaved = resumed.dock.cards.find((c) => c.title === 'Policy saved');
      if (resumed.dock.listRect && resumedSaved) {
        expectInside(resumedSaved.rect, resumed.dock.listRect, 'resumed Policy saved toast', 2);
        expect(resumedSaved.visibleAttr).toBe('true');
        expect(resumedSaved.timerPlayState).toBe('running');
      }

      // Updating an older keyed notification scrolls it back into view immediately.
      await browser.evaluate(`window.__dockHarness.notify({
        key: 'cluster-sync',
        tone: 'success',
        title: 'Connection to the cluster restored',
      })`);
      const updatedKeyed = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      const restored = updatedKeyed.dock.cards.find(
        (c) => c.title === 'Connection to the cluster restored',
      );
      if (updatedKeyed.dock.listRect && restored) {
        expectInside(restored.rect, updatedKeyed.dock.listRect, 'updated keyed toast', 2);
        expect(restored.hitOk).toBe(true);
        expect(restored.visibleAttr).toBe('true');
        expect(restored.timerPlayState).toBe('running');
      }
    },
    20_000,
  );

  it.each([
    [1024, 480],
    [1280, 420],
    [1280, 800],
    [1440, 900],
  ])(
    'docks notifications cleanly to the left of the open panel without shrinking or clipping at %ix%i (wide)',
    async (vw, vh) => {
      await browser.setViewport(vw, vh);
      await browser.evaluate('window.__dockHarness.reset(true)');

      const idle = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      expectPanelControlsUsable(idle, `${vw}x${vh} wide idle`);

      await browser.evaluate(`(async () => {
        await window.__dockHarness.notify({
          tone: 'warning',
          title: 'Rebalance queued',
          detail: 'Waiting for maintenance window.',
          persist: true,
        });
        await window.__dockHarness.toast('Policy saved', 'success');
      })()`);
      const active = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      expectInsideViewport(active.dock.rect, vw, vh, `${vw}x${vh} wide dock`);
      expect(active.dock.rect.right).toBeLessThanOrEqual((active.panel?.rect.left ?? 0) - 10);
      expect(Math.abs((active.panel?.rect.height ?? 0) - (idle.panel?.rect.height ?? 0))).toBeLessThan(
        1,
      );
      expect(active.dock.dismissAll?.hitOk).toBe(true);
      expect(active.dock.cards.every((card) => card.hitOk)).toBe(true);
      expectPanelControlsUsable(active, `${vw}x${vh} wide active`);
    },
    20_000,
  );

  it.each([
    [375, 600],
    [800, 420],
    [1280, 800],
  ])(
    'keeps launcher trigger and notifications strictly separated and clickable at %ix%i',
    async (vw, vh) => {
      await browser.setViewport(vw, vh);
      await browser.evaluate('window.__dockHarness.reset(false)');
      await browser.evaluate(`(async () => {
        await window.__dockHarness.notify({
          tone: 'info',
          title: 'Cluster snapshot exported',
          persist: true,
        });
        await window.__dockHarness.toast('Diagnostics copied', 'success');
      })()`);

      const snapshot = await browser.evaluate<LayoutSnapshot>('window.__dockHarness.measure()');
      expect(snapshot.panel).toBeNull();
      expect(snapshot.dock.footprint).toBe('launcher');
      expect(snapshot.launcher).not.toBeNull();
      if (snapshot.launcher) {
        expectInsideViewport(snapshot.launcher.rect, vw, vh, `${vw}x${vh} launcher`);
        expect(snapshot.launcher.hitOk).toBe(true);
        expectInsideViewport(snapshot.dock.rect, vw, vh, `${vw}x${vh} launcher dock`);
        expect(snapshot.dock.rect.bottom).toBeLessThanOrEqual(snapshot.launcher.rect.top - 14);
      }
      expect(snapshot.dock.dismissAll?.hitOk).toBe(true);
      expect(snapshot.dock.cards.every((card) => card.hitOk)).toBe(true);
    },
    20_000,
  );
});
