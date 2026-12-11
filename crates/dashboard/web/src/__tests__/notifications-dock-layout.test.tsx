import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, render, screen, within } from '@testing-library/react';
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

// jsdom can parse CSS rules, but does not perform layout. Test the actual declarations
// before proving the worst-case dock envelopes using the lengths defined by these rules.
function readDockStyles() {
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(readFileSync(GLOBALS_CSS_PATH, 'utf8'));
  return sheet.cssRules;
}

function readStyle(rules: CSSRuleList, selector: string): CSSStyleDeclaration {
  const rule = Array.from(rules).find(
    (entry): entry is CSSStyleRule =>
      entry instanceof CSSStyleRule && entry.selectorText === selector,
  );
  if (!rule) throw new Error(`Missing CSS rule for ${selector}`);
  return rule.style;
}

function readMedia(rules: CSSRuleList, selector: string): CSSMediaRule {
  const rule = Array.from(rules).find(
    (entry): entry is CSSMediaRule =>
      entry instanceof CSSMediaRule &&
      Array.from(entry.cssRules).some(
        (child) => child instanceof CSSStyleRule && child.selectorText === selector,
      ),
  );
  if (!rule) throw new Error(`Missing media rule for ${selector}`);
  return rule;
}

const SELECTOR = {
  launcher: `.${DOCK_CLASS.launcher}`,
  launcherTrigger: `.${DOCK_CLASS.launcherTrigger}`,
  panel: `.${DOCK_CLASS.panel}`,
  activePanel: `.${DOCK_CLASS.panel}[data-dock-notifications="active"]`,
  notifications: `.${DOCK_CLASS.notifications}`,
  launcherNotifications: `.${DOCK_CLASS.notifications}[data-dock="launcher"]`,
  panelNotifications: `.${DOCK_CLASS.notifications}[data-dock="panel"]`,
};

function expectDeclarations(
  rules: CSSRuleList,
  selector: string,
  expected: Record<string, string>,
) {
  const style = readStyle(rules, selector);
  for (const [property, value] of Object.entries(expected)) {
    const actual = style
      .getPropertyValue(property)
      .trim()
      .replace(/\s+/g, ' ')
      .replace(/\( /g, '(')
      .replace(/ \)/g, ')');
    expect(actual, `${selector}: ${property}`).toBe(value);
  }
}

function parseCssLengthPx(raw: string): number {
  const match = raw.trim().match(/^([0-9.]+)(px|rem)$/);
  if (!match) throw new Error(`Unsupported CSS length token: ${raw}`);
  const value = Number(match[1]);
  return match[2] === 'rem' ? value * 16 : value;
}

function readDockTokens(rules: CSSRuleList) {
  const root = Array.from(rules).find(
    (entry): entry is CSSStyleRule =>
      entry instanceof CSSStyleRule &&
      entry.selectorText === ':root' &&
      Boolean(entry.style.getPropertyValue('--dock-edge')),
  );
  if (!root) throw new Error('Missing dock token declarations in globals.css');

  const readVar = (name: string): string => {
    const value = root.style.getPropertyValue(name).trim();
    if (!value) throw new Error(`Missing CSS token ${name} in globals.css`);
    return value;
  };

  const clampRaw = readVar('--dock-compact-notify-max-height');
  const clampMatch = clampRaw.match(/^clamp\(\s*([^,]+),\s*([0-9.]+)vh,\s*([^)]+)\)$/);
  if (!clampMatch?.[1] || !clampMatch[2] || !clampMatch[3]) {
    throw new Error(`Unexpected --dock-compact-notify-max-height expression: ${clampRaw}`);
  }
  const wide = readMedia(rules, SELECTOR.panelNotifications);
  const mediaMatch = wide.conditionText.match(/^\(min-width:\s*([^)]+)\)$/);
  if (!mediaMatch?.[1]) throw new Error(`Unexpected wide media query: ${wide.conditionText}`);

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
      vhPercent: Number(clampMatch[2]),
      max: parseCssLengthPx(clampMatch[3]),
    },
    wideBreakpoint: parseCssLengthPx(mediaMatch[1]),
  };
}

function resolveCompactBandMaxHeight(tokens: ReturnType<typeof readDockTokens>, vh: number) {
  const preferred = (tokens.compactClamp.vhPercent / 100) * vh;
  return Math.min(tokens.compactClamp.max, Math.max(tokens.compactClamp.min, preferred));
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
    const rules = readDockStyles();
    const tokens = readDockTokens(rules);
    expect(tokens.panelWidth).toBe(392);
    expect(tokens.panelMaxHeight).toBe(560);
    expect(tokens.wideBreakpoint).toBe(1024);

    const tsFiles = [
      'components/shared/notifications/dock.ts',
      'components/shared/notifications/NotificationProvider.tsx',
      'components/pilot/PilotWidget.tsx',
      'components/pilot/Header.tsx',
      'components/pilot/PrescriptionsSection.tsx',
      'components/pilot/MessageList.tsx',
      'components/pilot/InputBar.tsx',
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

  it('binds every dock envelope to the shared CSS tokens, including responsive overrides', () => {
    const cssSource = readFileSync(GLOBALS_CSS_PATH, 'utf8');
    const rules = readDockStyles();
    const wide = readMedia(rules, SELECTOR.panelNotifications);

    const panelWidth = 'min(var(--dock-panel-width), calc(100vw - 2 * var(--dock-panel-edge)))';
    const fullPanelHeight =
      'min(var(--dock-panel-max-height), calc(100vh - 2 * var(--dock-panel-edge)))';

    expectDeclarations(rules, SELECTOR.launcher, {
      position: 'fixed',
      right: 'var(--dock-edge)',
      bottom: 'var(--dock-edge)',
    });
    expectDeclarations(rules, SELECTOR.launcherTrigger, {
      height: 'var(--dock-launcher-height)',
    });
    expectDeclarations(rules, SELECTOR.panel, {
      position: 'fixed',
      right: 'var(--dock-panel-edge)',
      bottom: 'var(--dock-panel-edge)',
      width: panelWidth,
      height: fullPanelHeight,
      'container-type': 'size',
      'container-name': 'dock-panel',
    });
    expectDeclarations(rules, SELECTOR.activePanel, {
      height:
        'min(var(--dock-panel-max-height), calc(100vh - 2 * var(--dock-panel-edge) - var(--dock-compact-notify-max-height) - var(--dock-panel-gap)))',
    });
    expectDeclarations(rules, `.${DOCK_CLASS.panelPrescriptionsSection}`, {
      display: 'flex',
      'flex-direction': 'column',
      'min-height': '1.75rem',
      overflow: 'hidden',
    });
    expectDeclarations(rules, `.${DOCK_CLASS.panelPrescriptions}`, {
      'min-height': '0px',
      'max-height': '10rem',
      'overflow-y': 'auto',
    });
    expectDeclarations(rules, `.${DOCK_CLASS.panelMessages}`, {
      'min-height': '2.5rem',
      'overflow-y': 'auto',
    });
    expectDeclarations(rules, SELECTOR.notifications, {
      position: 'fixed',
      right: 'var(--dock-edge)',
      bottom: 'var(--dock-edge)',
      width: 'min(var(--dock-stack-max-width), calc(100vw - 2 * var(--dock-edge)))',
      'max-height': 'calc(100vh - 2 * var(--dock-edge))',
    });
    expectDeclarations(rules, SELECTOR.launcherNotifications, {
      bottom: 'calc(var(--dock-edge) + var(--dock-launcher-height) + var(--dock-gap))',
      'max-height':
        'calc(100vh - 2 * var(--dock-edge) - var(--dock-launcher-height) - var(--dock-gap))',
    });
    expectDeclarations(rules, SELECTOR.panelNotifications, {
      top: 'var(--dock-panel-edge)',
      right: 'var(--dock-panel-edge)',
      bottom: 'auto',
      width: panelWidth,
      'max-height': 'var(--dock-compact-notify-max-height)',
    });
    expectDeclarations(wide.cssRules, SELECTOR.activePanel, { height: fullPanelHeight });
    expectDeclarations(wide.cssRules, SELECTOR.panelNotifications, {
      top: 'auto',
      right: 'calc(var(--dock-panel-edge) + var(--dock-panel-width) + var(--dock-panel-gap))',
      bottom: 'var(--dock-panel-edge)',
      width:
        'min(var(--dock-stack-max-width), calc(100vw - var(--dock-panel-edge) - var(--dock-panel-width) - var(--dock-panel-gap) - var(--dock-edge)))',
      'max-height': 'calc(100vh - 2 * var(--dock-panel-edge))',
    });

    // Panel compaction keys off actual panel container height (not viewport height) and pauses
    // countdowns on notifications scrolled outside the bounded dock list.
    expect(cssSource).not.toContain('@media (max-height: 36rem)');
    expect(cssSource).toContain('@container dock-panel (max-height: 28rem)');
    expect(cssSource).toContain('@container dock-panel (max-height: 15.5rem)');
    expect(cssSource).toContain(".notify-card[data-notify-visible='false'] .notify-timer");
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

    expect(dock).toBeEmptyDOMElement();
    expect(dock).toHaveClass('pointer-events-none', 'flex', 'flex-col');
    expect(panel).toHaveClass('flex', 'flex-col', 'overflow-hidden');

    // Idle and single notification use the same CSS selectors as the calculated envelopes.
    act(() => apiRef.current?.toast('Node drain started'));
    expect(dock).toHaveAttribute('data-dock-notifications', 'active');
    expect(panel).toHaveAttribute('data-dock-notifications', 'active');
    expect(within(dock).getByRole('status')).toHaveClass('pointer-events-auto', 'shrink-0');

    act(() => {
      apiRef.current?.notify({ tone: 'warning', title: 'Scrub deferred', persist: true });
      apiRef.current?.notify({ tone: 'success', title: 'Policy saved', persist: true });
      apiRef.current?.notify({ tone: 'info', title: 'Copied diagnostics', persist: true });
    });

    // The bounded dock shrinks its scrollable list, not the cards or Dismiss all.
    const list = dock.querySelector(`.${DOCK_CLASS.notificationsList}`);
    expect(list).toHaveClass('pointer-events-auto', 'min-h-0', 'overflow-y-auto');
    const dismissAll = within(dock).getByRole('button', { name: 'Dismiss all' });
    expect(dismissAll).toHaveClass('pointer-events-auto', 'shrink-0');
    expect(list?.contains(dismissAll)).toBe(false);
    const cards = within(dock).getAllByRole('status');
    expect(cards).toHaveLength(4);
    for (const card of cards) {
      expect(card).toHaveClass('pointer-events-auto', 'shrink-0');
      expect(list).toContainElement(card);
    }

    expect(within(panel).getByRole('button', { name: 'Close Pilot' })).toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: 'Analyze' })).toBeInTheDocument();
    expect(within(panel).getByRole('combobox', { name: 'Decision AI Tier-2 Mode' })).toBeInTheDocument();
    expect(within(panel).getByRole('textbox', { name: 'Ask Pilot' })).toBeInTheDocument();

    rerender(<Harness open={false} />);
    expect(dock).toHaveAttribute('data-dock', 'launcher');
    expect(dock).toHaveAttribute('data-dock-notifications', 'active');
    expect(screen.getByRole('button', { name: 'Open Pilot' })).toHaveClass(DOCK_CLASS.launcherTrigger);

    rerender(<Harness open />);
    const reopenedPanel = screen.getByRole('region', { name: 'AI Ops pilot' });
    expect(reopenedPanel).toHaveAttribute('data-dock-notifications', 'active');

    act(() => apiRef.current?.dismissAll());
    expect(dock).toHaveAttribute('data-dock-notifications', 'idle');
    expect(reopenedPanel).toHaveAttribute('data-dock-notifications', 'idle');
    expect(dock).toBeEmptyDOMElement();
  });

  it.each([
    [375, 667, 'compact'],
    [390, 600, 'compact'],
    [390, 480, 'compact'],
    [360, 480, 'compact'],
    [800, 480, 'compact'],
    [900, 420, 'compact'],
    [1023, 480, 'compact'],
    [1024, 480, 'wide'],
    [1280, 480, 'wide'],
    [1280, 800, 'wide'],
    [1440, 900, 'wide'],
  ] as const)('keeps the active and idle panel envelopes within %ix%i (%s)', (vw, vh, mode) => {
    const tokens = readDockTokens(readDockStyles());
    const isWide = vw >= tokens.wideBreakpoint;
    expect(isWide).toBe(mode === 'wide');

    const panelWidth = Math.min(tokens.panelWidth, vw - 2 * tokens.panelEdge);
    const panelLeft = vw - tokens.panelEdge - panelWidth;
    const panelBottom = vh - tokens.panelEdge;
    const idleHeight = Math.min(tokens.panelMaxHeight, vh - 2 * tokens.panelEdge);
    const band = resolveCompactBandMaxHeight(tokens, vh);
    const activeHeight = isWide
      ? idleHeight
      : Math.min(tokens.panelMaxHeight, vh - 2 * tokens.panelEdge - band - tokens.panelGap);

    expect(panelWidth).toBeGreaterThan(0);
    expect(panelLeft).toBeGreaterThanOrEqual(tokens.panelEdge);
    expect(panelBottom).toBeLessThan(vh);
    for (const height of [idleHeight, activeHeight]) {
      expect(height).toBeGreaterThanOrEqual(240);
      expect(panelBottom - height).toBeGreaterThanOrEqual(tokens.panelEdge - 0.01);
    }

    // Assume notifications fill their entire max-height even if fewer cards are present.
    // Non-overlap of these worst-case envelopes also covers a single notification.
    if (isWide) {
      const dockOffset = tokens.panelEdge + tokens.panelWidth + tokens.panelGap;
      const dockRight = vw - dockOffset;
      const dockWidth = Math.min(tokens.stackMaxWidth, dockRight - tokens.edge);
      const dockMaxHeight = vh - 2 * tokens.panelEdge;

      expect(dockWidth).toBeGreaterThan(0);
      expect(dockRight - dockWidth).toBeGreaterThanOrEqual(tokens.edge);
      expect(dockMaxHeight).toBeGreaterThan(0);
      expect(dockRight + tokens.panelGap).toBeLessThanOrEqual(panelLeft);
      expect(panelBottom - dockMaxHeight).toBeGreaterThanOrEqual(tokens.panelEdge);
      expect(activeHeight).toBe(idleHeight);
    } else {
      expect(band).toBeGreaterThan(0);
      expect(tokens.panelEdge + band + tokens.panelGap).toBeLessThanOrEqual(
        panelBottom - activeHeight + 0.01,
      );
      expect(activeHeight).toBeLessThanOrEqual(idleHeight);
    }
  });

  it.each([
    [375, 600],
    [800, 420],
    [1280, 800],
  ])('keeps the launcher and maximum notification envelope separated at %ix%i', (vw, vh) => {
    const tokens = readDockTokens(readDockStyles());
    const launcherTop = vh - tokens.edge - tokens.launcherHeight;
    const dockBottomOffset = tokens.edge + tokens.launcherHeight + tokens.gap;
    const dockBottom = vh - dockBottomOffset;
    const dockMaxHeight = vh - 2 * tokens.edge - tokens.launcherHeight - tokens.gap;
    const dockWidth = Math.min(tokens.stackMaxWidth, vw - 2 * tokens.edge);

    expect(tokens.launcherHeight).toBeGreaterThan(0);
    expect(dockWidth).toBeGreaterThan(0);
    expect(vw - tokens.edge - dockWidth).toBeGreaterThanOrEqual(tokens.edge);
    expect(dockMaxHeight).toBeGreaterThan(0);
    expect(dockBottom - dockMaxHeight).toBeGreaterThanOrEqual(tokens.edge);
    expect(dockBottom + tokens.gap).toBeLessThanOrEqual(launcherTop);
  });
});
