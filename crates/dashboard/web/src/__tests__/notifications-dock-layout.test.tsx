import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { act, render, screen } from '@testing-library/react';
import { compile as compileTailwind } from 'tailwindcss';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PilotWidget } from '@/components/pilot/PilotWidget';
import {
  DOCK_CLASS,
  NotificationProvider,
  useNotifications,
} from '@/components/shared/notifications';
import * as api from '@/lib/api';
import { CONFIGURED_AUTOPILOT_STATUS } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getAutopilotPrescriptions: vi.fn(),
    askAutopilot: vi.fn(),
    runAutopilotDecide: vi.fn(),
    setDecisionAiMode: vi.fn(),
  };
});

const SRC_ROOT = resolve(__dirname, '..');
const GLOBALS_CSS_PATH = resolve(SRC_ROOT, 'styles/globals.css');

// Matches apps/console/src/shared/http.rs (`style-src 'self'`, no unsafe-inline), with
// `frame-ancestors 'self'` so the local same-origin test harness can host each viewport iframe.
const CONSOLE_STYLE_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'";

interface Rect {
  top: number;
  right: number;
  bottom: number;
  left: number;
  width: number;
  height: number;
}

function rectsOverlap(a: Rect, b: Rect, epsilon = 0.5): boolean {
  return (
    a.left < b.right - epsilon &&
    a.right > b.left + epsilon &&
    a.top < b.bottom - epsilon &&
    a.bottom > b.top + epsilon
  );
}

interface DockCssTokens {
  edge: number;
  gap: number;
  launcherHeight: number;
  panelEdge: number;
  panelGap: number;
  panelWidth: number;
  panelMaxHeight: number;
  stackMaxWidth: number;
  compactClamp: { min: number; vhPercent: number; max: number };
  wideBreakpoint: number;
}

function parseCssLengthPx(raw: string): number {
  const value = raw.trim();
  if (value.endsWith('rem')) return Number.parseFloat(value) * 16;
  if (value.endsWith('px')) return Number.parseFloat(value);
  throw new Error(`Unsupported CSS length token: ${value}`);
}

function parseDockTokensFromGlobalsCss(css: string): DockCssTokens {
  const readVar = (name: string): string => {
    const match = css.match(new RegExp(`${name}:\\s*([^;]+);`));
    if (!match?.[1]) throw new Error(`Missing CSS token ${name} in globals.css`);
    return match[1].trim();
  };

  const clampRaw = readVar('--dock-compact-notify-max-height');
  const clampMatch = clampRaw.match(/^clamp\(\s*([^,]+),\s*([0-9.]+)vh,\s*([^)]+)\)$/);
  if (!clampMatch?.[1] || !clampMatch[2] || !clampMatch[3]) {
    throw new Error(`Unexpected --dock-compact-notify-max-height expression: ${clampRaw}`);
  }

  const mediaMatch = css.match(
    /@media\s*\(min-width:\s*([^)]+)\)\s*\{[\s\S]*?\.dock-notifications\[data-dock='panel'\]/,
  );
  if (!mediaMatch?.[1]) {
    throw new Error('Missing wide-screen @media rule for .dock-notifications[data-dock="panel"]');
  }

  return {
    edge: parseCssLengthPx(readVar('--dock-edge')),
    gap: parseCssLengthPx(readVar('--dock-gap')),
    launcherHeight: parseCssLengthPx(readVar('--dock-launcher-height')),
    panelEdge: parseCssLengthPx(readVar('--dock-panel-edge')),
    panelGap: parseCssLengthPx(readVar('--dock-panel-gap')),
    panelWidth: parseCssLengthPx(readVar('--dock-panel-width')),
    panelMaxHeight: parseCssLengthPx(readVar('--dock-panel-max-height')),
    stackMaxWidth: parseCssLengthPx(readVar('--dock-stack-max-width')),
    compactClamp: {
      min: parseCssLengthPx(clampMatch[1]),
      vhPercent: Number.parseFloat(clampMatch[2]),
      max: parseCssLengthPx(clampMatch[3]),
    },
    wideBreakpoint: parseCssLengthPx(mediaMatch[1]),
  };
}

function resolveCompactBandMaxHeight(tokens: DockCssTokens, vh: number): number {
  const preferred = (tokens.compactClamp.vhPercent / 100) * vh;
  return Math.min(tokens.compactClamp.max, Math.max(tokens.compactClamp.min, preferred));
}

function computeCssLayout(
  tokens: DockCssTokens,
  vw: number,
  vh: number,
  footprint: 'launcher' | 'panel',
  notificationsActive: boolean,
): { dock: Rect; pilot: Rect } {
  if (footprint === 'launcher') {
    const launcherWidth = 96;
    const pilot: Rect = {
      right: vw - tokens.edge,
      left: vw - tokens.edge - launcherWidth,
      bottom: vh - tokens.edge,
      top: vh - tokens.edge - tokens.launcherHeight,
      width: launcherWidth,
      height: tokens.launcherHeight,
    };
    const dockWidth = Math.min(tokens.stackMaxWidth, vw - 2 * tokens.edge);
    const dockBottomOffset = tokens.edge + tokens.launcherHeight + tokens.gap;
    const dockHeight = Math.min(220, vh - tokens.edge - dockBottomOffset);
    const dock: Rect = {
      right: vw - tokens.edge,
      left: vw - tokens.edge - dockWidth,
      bottom: vh - dockBottomOffset,
      top: vh - dockBottomOffset - dockHeight,
      width: dockWidth,
      height: dockHeight,
    };
    return { dock, pilot };
  }

  const isWide = vw >= tokens.wideBreakpoint;
  const compactBand = resolveCompactBandMaxHeight(tokens, vh);
  const panelWidth = Math.min(tokens.panelWidth, vw - 2 * tokens.panelEdge);
  const panelHeight =
    !isWide && notificationsActive
      ? Math.min(
          tokens.panelMaxHeight,
          vh - 2 * tokens.panelEdge - compactBand - tokens.panelGap,
        )
      : Math.min(tokens.panelMaxHeight, vh - 2 * tokens.panelEdge);

  const pilot: Rect = {
    right: vw - tokens.panelEdge,
    left: vw - tokens.panelEdge - panelWidth,
    bottom: vh - tokens.panelEdge,
    top: vh - tokens.panelEdge - panelHeight,
    width: panelWidth,
    height: panelHeight,
  };

  if (isWide) {
    const dockRightOffset = tokens.panelEdge + tokens.panelWidth + tokens.panelGap;
    const dockWidth = Math.min(tokens.stackMaxWidth, vw - dockRightOffset - tokens.edge);
    const dockHeight = Math.min(260, vh - 2 * tokens.panelEdge);
    const dock: Rect = {
      right: vw - dockRightOffset,
      left: vw - dockRightOffset - dockWidth,
      bottom: vh - tokens.panelEdge,
      top: vh - tokens.panelEdge - dockHeight,
      width: dockWidth,
      height: dockHeight,
    };
    return { dock, pilot };
  }

  const dockWidth = Math.min(tokens.panelWidth, vw - 2 * tokens.panelEdge);
  const dockHeight = notificationsActive ? compactBand : 0;
  const dock: Rect = {
    right: vw - tokens.panelEdge,
    left: vw - tokens.panelEdge - dockWidth,
    top: tokens.panelEdge,
    bottom: tokens.panelEdge + dockHeight,
    width: dockWidth,
    height: dockHeight,
  };
  return { dock, pilot };
}

function findChromeBinary(): string | null {
  const candidates = [
    process.env.CHROME_BIN,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter((candidate): candidate is string => Boolean(candidate));

  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

async function loadCompiledConsoleCss(htmlSamples: string[]): Promise<string> {
  const globalsCss = readFileSync(GLOBALS_CSS_PATH, 'utf8');
  const tailwindIndexPath = resolve(SRC_ROOT, '../node_modules/tailwindcss/index.css');
  const tailwindIndexCss = readFileSync(tailwindIndexPath, 'utf8');
  const compiler = await compileTailwind(globalsCss, {
    loadStylesheet: async (id) => {
      if (id === 'tailwindcss') {
        return {
          path: tailwindIndexPath,
          content: tailwindIndexCss,
          base: resolve(SRC_ROOT, '..'),
        };
      }
      throw new Error(`Unexpected stylesheet import in test compile: ${id}`);
    },
  });

  const candidates = new Set<string>();
  const classAttrRe = /class="([^"]+)"/g;
  for (const html of htmlSamples) {
    for (const match of html.matchAll(classAttrRe)) {
      for (const token of (match[1] ?? '').split(/\s+/)) {
        if (token) candidates.add(token);
      }
    }
  }
  return compiler.build([...candidates]);
}

async function renderDockFixtureHtml(options: {
  open: boolean;
  notificationCount: number;
}): Promise<string> {
  type NotifyApi = ReturnType<typeof useNotifications>;
  const apiRef: { current: NotifyApi | null } = { current: null };

  function Capture() {
    apiRef.current = useNotifications();
    return null;
  }

  const { container, unmount } = render(
    <NotificationProvider>
      <Capture />
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
        activeViewLabel="Overview"
        attachedTarget={null}
        open={options.open}
        onOpenChange={() => {}}
        onClearAttachedTarget={() => {}}
        onAfterAction={() => {}}
        csrfToken="csrf-layout-test"
        locale="en"
      />
    </NotificationProvider>,
  );

  // Flush initial prescription fetch effect inside act so React state settles cleanly.
  await act(async () => {
    await Promise.resolve();
  });

  const notifications = [
    {
      tone: 'error' as const,
      title: 'Lost connection to the cluster',
      detail: 'The service is busy or temporarily unavailable.',
      persist: true,
    },
    {
      tone: 'warning' as const,
      title: 'Scrub pass deferred on node-2',
      detail: 'Waiting for replica catch-up before retrying.',
      persist: true,
    },
    {
      tone: 'success' as const,
      title: 'Bucket lifecycle policy saved',
      detail: 'Updated transition schedule across 4 shards.',
      persist: true,
    },
    {
      tone: 'info' as const,
      title: 'Copied diagnostic bundle link',
      detail: 'Valid for the current admin session.',
      persist: true,
    },
  ];

  for (let i = 0; i < options.notificationCount; i += 1) {
    const entry = notifications[i];
    if (entry) {
      act(() => apiRef.current?.notify(entry));
    }
  }

  const html = container.innerHTML;
  unmount();
  return html;
}

interface BrowserScenarioSpec {
  id: string;
  vw: number;
  vh: number;
  mode: 'launcher' | 'panel';
  notificationCount: number;
  html: string;
}

interface BrowserScenarioMeasurement {
  id: string;
  vw: number;
  vh: number;
  dockRect: Rect;
  pilotRect: Rect;
  closeButtonHit: boolean;
  analyzeButtonHit: boolean;
  decisionModeHit: boolean;
  inputHit: boolean;
  launcherButtonHit: boolean;
  dismissAllHit: boolean;
  firstCardHit: boolean;
  listScrollHeight: number;
  listClientHeight: number;
}

async function measureScenariosInHeadlessChrome(
  chromePath: string,
  css: string,
  scenarios: BrowserScenarioSpec[],
): Promise<BrowserScenarioMeasurement[]> {
  const pages = new Map<string, { contentType: string; body: string; csp?: string }>();
  pages.set('/console.css', { contentType: 'text/css; charset=utf-8', body: css });

  for (const scenario of scenarios) {
    pages.set(`/case-${scenario.id}.html`, {
      contentType: 'text/html; charset=utf-8',
      csp: CONSOLE_STYLE_CSP,
      body: `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <link rel="stylesheet" href="/console.css">
</head>
<body>${scenario.html}</body>
</html>`,
    });
  }

  const scenarioMeta = scenarios.map(({ id, vw, vh, mode, notificationCount }) => ({
    id,
    vw,
    vh,
    mode,
    notificationCount,
  }));

  const harnessHtml = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><style>body{margin:0}#viewport{position:fixed;top:0;left:0;border:0;display:block}</style></head>
<body>
  <iframe id="viewport"></iframe>
  <pre id="results"></pre>
  <script>
    const SCENARIOS = ${JSON.stringify(scenarioMeta)};
    function hitMatches(doc, el) {
      if (!el) return false;
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return false;
      const cx = r.left + r.width / 2;
      const cy = r.top + r.height / 2;
      const target = doc.elementFromPoint(cx, cy);
      return Boolean(target && (target === el || el.contains(target)));
    }
    function rectOf(el) {
      const r = el.getBoundingClientRect();
      return { top: r.top, right: r.right, bottom: r.bottom, left: r.left, width: r.width, height: r.height };
    }
    const iframe = document.getElementById('viewport');
    async function runAll() {
      const results = [];
      for (const s of SCENARIOS) {
        iframe.style.width = s.vw + 'px';
        iframe.style.height = s.vh + 'px';
        await new Promise((resolve) => {
          iframe.addEventListener('load', resolve, { once: true });
          iframe.src = '/case-' + s.id + '.html';
        });
        const doc = iframe.contentDocument;
        const win = iframe.contentWindow;
        for (const anim of doc.getAnimations()) {
          anim.finish();
        }
        const dock = doc.querySelector('[aria-label="Notifications"]');
        const pilot = s.mode === 'panel'
          ? doc.querySelector('[aria-label="AI Ops pilot"]')
          : doc.querySelector('.${DOCK_CLASS.launcher}');
        const closeBtn = doc.querySelector('[aria-label="Close Pilot"]');
        const analyzeBtn = Array.from(doc.querySelectorAll('button')).find((b) =>
          (b.textContent || '').includes('Analyze')
        );
        const decisionModeBtn = doc.querySelector('[aria-label="Decision AI Tier-2 Mode"]');
        const inputEl = doc.querySelector('input[aria-label="Ask Pilot"]');
        const launcherBtn = doc.querySelector('[aria-label="Open Pilot"]');
        const dismissAllBtn = Array.from(doc.querySelectorAll('button')).find((b) =>
          (b.textContent || '').includes('Dismiss all')
        );
        const firstCard = doc.querySelector('[role="alert"], [role="status"]');
        const listEl = doc.querySelector('.${DOCK_CLASS.notificationsList}');
        results.push({
          id: s.id,
          vw: win.innerWidth,
          vh: win.innerHeight,
          dockRect: rectOf(dock),
          pilotRect: rectOf(pilot),
          closeButtonHit: hitMatches(doc, closeBtn),
          analyzeButtonHit: hitMatches(doc, analyzeBtn),
          decisionModeHit: hitMatches(doc, decisionModeBtn),
          inputHit: hitMatches(doc, inputEl),
          launcherButtonHit: hitMatches(doc, launcherBtn),
          dismissAllHit: hitMatches(doc, dismissAllBtn),
          firstCardHit: hitMatches(doc, firstCard),
          listScrollHeight: listEl ? listEl.scrollHeight : 0,
          listClientHeight: listEl ? listEl.clientHeight : 0,
        });
      }
      document.getElementById('results').textContent = JSON.stringify(results);
    }
    runAll();
  </script>
</body>
</html>`;
  pages.set('/harness.html', { contentType: 'text/html; charset=utf-8', body: harnessHtml });

  const server = createServer((req, res) => {
    const pathname = (req.url ?? '/').split('?')[0] ?? '/';
    const entry = pages.get(pathname);
    if (!entry) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    const headers: Record<string, string> = { 'content-type': entry.contentType };
    if (entry.csp) headers['content-security-policy'] = entry.csp;
    res.writeHead(200, headers);
    res.end(entry.body);
  });

  await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  const address = server.address();
  if (!address || typeof address === 'string') {
    server.close();
    throw new Error('Failed to bind local layout test HTTP server');
  }

  const profileDir = mkdtempSync(join(tmpdir(), 'gamja-dock-chrome-'));
  try {
    const args = [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-dev-shm-usage',
      `--user-data-dir=${profileDir}`,
      '--window-size=1600,1000',
      '--virtual-time-budget=2000',
      '--dump-dom',
    ];
    if (process.platform === 'linux') {
      args.push('--no-sandbox');
    }
    args.push(`http://127.0.0.1:${address.port}/harness.html`);

    const dom = await new Promise<string>((resolveDom, rejectDom) => {
      execFile(
        chromePath,
        args,
        { encoding: 'utf8', timeout: 20_000, maxBuffer: 10 * 1024 * 1024 },
        (error, stdout) => {
          if (error) rejectDom(error);
          else resolveDom(stdout);
        },
      );
    });

    const match = dom.match(/<pre id="results">([^<]+)<\/pre>/);
    if (!match?.[1]) {
      throw new Error('Headless Chrome did not emit layout measurement results');
    }
    const decoded = match[1]
      .replace(/&quot;/g, '"')
      .replace(/&amp;/g, '&')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>');
    return JSON.parse(decoded) as BrowserScenarioMeasurement[];
  } finally {
    server.close();
    rmSync(profileDir, { recursive: true, force: true });
  }
}

describe('Notification dock & Pilot shared geometry authority', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getAutopilotPrescriptions).mockResolvedValue({
      prescriptions: [],
      total: 0,
    });
  });

  it('keeps all dock pixel/rem geometry in styles/globals.css with zero copied arithmetic in TS/TSX', () => {
    const css = readFileSync(GLOBALS_CSS_PATH, 'utf8');
    const tokens = parseDockTokensFromGlobalsCss(css);
    expect(tokens.panelWidth).toBe(392);
    expect(tokens.panelMaxHeight).toBe(560);
    expect(tokens.wideBreakpoint).toBe(1024);

    // Every layout rule consumes shared CSS variables instead of duplicating raw numbers.
    expect(css).toContain('right: calc(var(--dock-panel-edge) + var(--dock-panel-width) + var(--dock-panel-gap));');
    expect(css).toContain('bottom: calc(var(--dock-edge) + var(--dock-launcher-height) + var(--dock-gap));');
    expect(css).toContain('max-height: var(--dock-compact-notify-max-height);');
    expect(css).toContain(".dock-panel[data-dock-notifications='active']");

    const tsFiles = [
      'components/shared/notifications/dock.ts',
      'components/shared/notifications/NotificationProvider.tsx',
      'components/pilot/PilotWidget.tsx',
    ];
    const forbiddenGeometryLiterals = [
      /\b392px\b/,
      /\b560px\b/,
      /\bbottom-18\b/,
      /calc\(392px/,
      /calc\(100vh-1\.5rem\)/,
      /calc\(100vw-1\.5rem\)/,
    ];

    for (const rel of tsFiles) {
      const source = readFileSync(resolve(SRC_ROOT, rel), 'utf8');
      for (const pattern of forbiddenGeometryLiterals) {
        expect(source, `${rel} must not duplicate dock geometry matching ${pattern}`).not.toMatch(
          pattern,
        );
      }
    }
  });

  it('synchronizes PilotWidget and NotificationProvider dock state without inline styles', async () => {
    type NotifyApi = ReturnType<typeof useNotifications>;
    const apiRef: { current: NotifyApi | null } = { current: null };

    function Capture() {
      apiRef.current = useNotifications();
      return null;
    }

    function Harness({ open }: { open: boolean }) {
      return (
        <NotificationProvider>
          <Capture />
          <PilotWidget
            workspace="admin"
            isAdmin
            autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
            activeViewLabel="Overview"
            attachedTarget={null}
            open={open}
            onOpenChange={() => {}}
            onClearAttachedTarget={() => {}}
            onAfterAction={() => {}}
            csrfToken="csrf"
            locale="en"
          />
        </NotificationProvider>
      );
    }

    const { rerender } = render(<Harness open={false} />);
    await act(async () => {
      await Promise.resolve();
    });
    const dock = screen.getByRole('region', { name: 'Notifications' });
    const launcherBtn = screen.getByRole('button', { name: 'Open Pilot' });
    expect(dock).toHaveAttribute('data-dock', 'launcher');
    expect(dock).toHaveAttribute('data-dock-notifications', 'idle');
    expect(dock).toHaveClass(DOCK_CLASS.notifications);
    expect(launcherBtn).toHaveClass(DOCK_CLASS.launcherTrigger);
    expect(launcherBtn.parentElement).toHaveClass(DOCK_CLASS.launcher);
    expect(dock).not.toHaveAttribute('style');
    expect(launcherBtn.parentElement).not.toHaveAttribute('style');

    rerender(<Harness open />);
    const panel = screen.getByRole('region', { name: 'AI Ops pilot' });
    expect(dock).toHaveAttribute('data-dock', 'panel');
    expect(panel).toHaveClass(DOCK_CLASS.panel);
    expect(panel).toHaveAttribute('data-dock-notifications', 'idle');
    expect(panel).not.toHaveAttribute('style');

    act(() => apiRef.current?.toast('Node drain started'));
    expect(dock).toHaveAttribute('data-dock-notifications', 'active');
    expect(panel).toHaveAttribute('data-dock-notifications', 'active');

    act(() => apiRef.current?.dismissAll());
    expect(dock).toHaveAttribute('data-dock-notifications', 'idle');
    expect(panel).toHaveAttribute('data-dock-notifications', 'idle');
  });

  it('guarantees non-overlapping CSS geometry from globals.css across mobile, short, boundary, wide, and launcher viewports', () => {
    const tokens = parseDockTokensFromGlobalsCss(readFileSync(GLOBALS_CSS_PATH, 'utf8'));

    const compactPanelViewports: Array<[number, number]> = [
      [375, 667],
      [390, 600],
      [360, 480],
      [800, 480],
      [900, 420],
      [1023, 480],
    ];
    for (const [vw, vh] of compactPanelViewports) {
      const { dock, pilot } = computeCssLayout(tokens, vw, vh, 'panel', true);
      expect(rectsOverlap(dock, pilot), `compact ${vw}x${vh} overlap`).toBe(false);
      expect(dock.bottom + tokens.panelGap).toBeLessThanOrEqual(pilot.top + 0.01);
      expect(dock.top).toBeGreaterThanOrEqual(0);
      expect(pilot.bottom).toBeLessThanOrEqual(vh);
      expect(pilot.height).toBeGreaterThanOrEqual(240);
    }

    const widePanelViewports: Array<[number, number]> = [
      [1024, 480],
      [1280, 480],
      [1280, 800],
      [1440, 900],
    ];
    for (const [vw, vh] of widePanelViewports) {
      const { dock, pilot } = computeCssLayout(tokens, vw, vh, 'panel', true);
      expect(rectsOverlap(dock, pilot), `wide ${vw}x${vh} overlap`).toBe(false);
      expect(dock.right + tokens.panelGap).toBeLessThanOrEqual(pilot.left + 0.01);
      expect(dock.left).toBeGreaterThanOrEqual(tokens.edge - 0.01);
      expect(pilot.right).toBeLessThanOrEqual(vw);
    }

    const launcherViewports: Array<[number, number]> = [
      [375, 600],
      [800, 420],
      [1280, 800],
    ];
    for (const [vw, vh] of launcherViewports) {
      const { dock, pilot } = computeCssLayout(tokens, vw, vh, 'launcher', true);
      expect(rectsOverlap(dock, pilot), `launcher ${vw}x${vh} overlap`).toBe(false);
      expect(dock.bottom + tokens.gap).toBeLessThanOrEqual(pilot.top + 0.01);
      expect(dock.top).toBeGreaterThanOrEqual(tokens.edge - 0.01);
    }
  });

  const chromeBin = findChromeBinary();

  it.runIf(Boolean(chromeBin))(
    'verifies real browser bounding boxes and elementFromPoint hit-testing under strict CSP across narrow, short, and wide viewports',
    async () => {
      const panelIdleHtml = await renderDockFixtureHtml({ open: true, notificationCount: 0 });
      const panelSingleHtml = await renderDockFixtureHtml({ open: true, notificationCount: 1 });
      const panelMultiHtml = await renderDockFixtureHtml({ open: true, notificationCount: 4 });
      const launcherMultiHtml = await renderDockFixtureHtml({ open: false, notificationCount: 4 });

      const css = await loadCompiledConsoleCss([
        panelIdleHtml,
        panelSingleHtml,
        panelMultiHtml,
        launcherMultiHtml,
      ]);

      const scenarios: BrowserScenarioSpec[] = [
        { id: 'mobile-short-idle', vw: 390, vh: 480, mode: 'panel', notificationCount: 0, html: panelIdleHtml },
        { id: 'mobile-single', vw: 375, vh: 667, mode: 'panel', notificationCount: 1, html: panelSingleHtml },
        { id: 'mobile-short-multi', vw: 390, vh: 480, mode: 'panel', notificationCount: 4, html: panelMultiHtml },
        { id: 'narrow-desktop-short', vw: 800, vh: 480, mode: 'panel', notificationCount: 4, html: panelMultiHtml },
        { id: 'below-lg-boundary', vw: 1023, vh: 480, mode: 'panel', notificationCount: 4, html: panelMultiHtml },
        { id: 'at-lg-short', vw: 1024, vh: 480, mode: 'panel', notificationCount: 4, html: panelMultiHtml },
        { id: 'wide-desktop', vw: 1280, vh: 800, mode: 'panel', notificationCount: 4, html: panelMultiHtml },
        { id: 'launcher-mobile', vw: 375, vh: 600, mode: 'launcher', notificationCount: 4, html: launcherMultiHtml },
        { id: 'launcher-short', vw: 800, vh: 420, mode: 'launcher', notificationCount: 4, html: launcherMultiHtml },
        { id: 'launcher-wide', vw: 1280, vh: 800, mode: 'launcher', notificationCount: 4, html: launcherMultiHtml },
      ];

      const results = await measureScenariosInHeadlessChrome(chromeBin as string, css, scenarios);
      expect(results).toHaveLength(scenarios.length);

      for (const spec of scenarios) {
        const m = results.find((entry) => entry.id === spec.id);
        expect(m, `missing measurement for ${spec.id}`).toBeDefined();
        if (!m) continue;

        expect(m.vw).toBe(spec.vw);
        expect(m.vh).toBe(spec.vh);
        expect(m.pilotRect.width).toBeGreaterThan(0);
        expect(m.pilotRect.height).toBeGreaterThan(0);
        expect(m.pilotRect.top, `${spec.id} pilot top`).toBeGreaterThanOrEqual(0);
        expect(m.pilotRect.bottom, `${spec.id} pilot bottom`).toBeLessThanOrEqual(spec.vh + 0.5);
        expect(m.pilotRect.left, `${spec.id} pilot left`).toBeGreaterThanOrEqual(0);
        expect(m.pilotRect.right, `${spec.id} pilot right`).toBeLessThanOrEqual(spec.vw + 0.5);

        if (spec.notificationCount === 0) {
          // Idle dock collapses to zero height so Pilot reclaims the full available viewport.
          expect(m.dockRect.height, `${spec.id} idle dock height`).toBe(0);
          expect(m.pilotRect.height, `${spec.id} idle panel uses full height`).toBeCloseTo(
            spec.vh - 24,
            0,
          );
          expect(m.closeButtonHit, `${spec.id} Close Pilot unobscured`).toBe(true);
          expect(m.analyzeButtonHit, `${spec.id} Analyze unobscured`).toBe(true);
          expect(m.decisionModeHit, `${spec.id} Decision AI mode unobscured`).toBe(true);
          expect(m.inputHit, `${spec.id} InputBar unobscured`).toBe(true);
          continue;
        }

        expect(m.dockRect.width).toBeGreaterThan(0);
        expect(m.dockRect.height).toBeGreaterThan(0);

        // Fundamental non-overlap and viewport-containment invariants.
        expect(rectsOverlap(m.dockRect, m.pilotRect), `${spec.id} rects overlap`).toBe(false);
        expect(m.dockRect.top, `${spec.id} dock top`).toBeGreaterThanOrEqual(0);
        expect(m.dockRect.bottom, `${spec.id} dock bottom`).toBeLessThanOrEqual(spec.vh + 0.5);

        expect(m.firstCardHit, `${spec.id} first notification clickable`).toBe(true);
        if (spec.notificationCount > 1) {
          expect(m.dismissAllHit, `${spec.id} Dismiss all clickable`).toBe(true);
        }

        if (spec.mode === 'launcher') {
          expect(m.dockRect.bottom + 15.5, `${spec.id} launcher vertical gap`).toBeLessThanOrEqual(
            m.pilotRect.top,
          );
          expect(m.launcherButtonHit, `${spec.id} Open Pilot clickable`).toBe(true);
        } else {
          expect(m.closeButtonHit, `${spec.id} Close Pilot unobscured`).toBe(true);
          expect(m.analyzeButtonHit, `${spec.id} Analyze unobscured`).toBe(true);
          expect(m.decisionModeHit, `${spec.id} Decision AI mode unobscured`).toBe(true);
          expect(m.inputHit, `${spec.id} InputBar unobscured`).toBe(true);

          if (spec.vw < 1024) {
            expect(m.dockRect.bottom + 11.5, `${spec.id} compact vertical gap`).toBeLessThanOrEqual(
              m.pilotRect.top,
            );
            if (spec.notificationCount > 1) {
              expect(
                m.listScrollHeight,
                `${spec.id} compact multi-notification list scrolls inside reserved band`,
              ).toBeGreaterThan(m.listClientHeight);
            }
          } else {
            expect(m.dockRect.right + 11.5, `${spec.id} wide horizontal gap`).toBeLessThanOrEqual(
              m.pilotRect.left,
            );
          }
        }
      }
    },
    30_000,
  );
});
