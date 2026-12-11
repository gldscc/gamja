import * as React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AdminQuickOpenDialog } from '@/components/command/AdminQuickOpenDialog';
import { UserQuickOpenDialog } from '@/components/command/UserQuickOpenDialog';
import { ADMIN_NAV_ITEMS } from '@/components/layout/adminNav';
import { lazyView, ViewErrorBoundary } from '@/components/layout/ViewBoundary';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import { DetailSheet, type DetailTarget } from '@/components/shared/DetailSheet';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TooltipProvider } from '@/components/ui/tooltip';
import { OverviewView } from '@/views/admin/OverviewView';
import {
  ADMIN_SESSION,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
  SAMPLE_AGENT,
  SAMPLE_TABLE, LIVE_SYNC } from './fixtures';

vi.mock('@/components/admin/adminApi', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/admin/adminApi')>();
  return {
    ...actual,
    loadNodeSnapshotSafe: vi.fn().mockResolvedValue(null),
  };
});

describe('ConsoleShell & QuickOpenDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders obsidian rail and clean top bar with ONLY left h1 and right Quick Open + Doctor', () => {
    const onOpenQuickOpen = vi.fn();
    const onOpenDoctor = vi.fn();

    const { container } = render(
      <ConsoleShell
        session={ADMIN_SESSION}
        workspace="admin"
        navItems={ADMIN_NAV_ITEMS}
        homePage="overview"
        activePage="overview"
        pageTitle="Overview"
        locale="en"
        onNavigate={vi.fn()}
        onWorkspaceChange={vi.fn()}
        onLocaleChange={vi.fn()}
        onSignOut={vi.fn()}
        onOpenQuickOpen={onOpenQuickOpen}
        onOpenDoctor={onOpenDoctor}
      >
        <div>Body content</div>
      </ConsoleShell>,
    );

    const aside = container.querySelector('aside');
    expect(aside).toHaveClass('lg:bg-rail');

    const header = container.querySelector('header');
    expect(header).not.toBeNull();
    const h1 = within(header!).getByRole('heading', { level: 1, name: 'Overview' });
    expect(h1).toBeInTheDocument();

    const headerButtons = within(header!).getAllByRole('button');
    // Mobile menu button + Quick Open + Doctor = 3 buttons; zero pulse strip or extra badges
    expect(headerButtons.map((b) => b.getAttribute('aria-label'))).toEqual([
      'Open navigation menu',
      'Quick Open',
      'Doctor diagnostics',
    ]);
    expect(within(header!).queryByText(/Healthy|Fenced|p99|IOPS/i)).toBeNull();
    expect(container.querySelectorAll('select')).toHaveLength(0);
  });

  it('opens AdminQuickOpenDialog on Cmd/Ctrl+K with only admin commands and filters nodes', async () => {
    const user = userEvent.setup();
    const onSelectNav = vi.fn();
    function Harness() {
      const [open, setOpen] = React.useState(false);
      React.useEffect(() => {
        const handler = (e: KeyboardEvent) => {
          if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            setOpen((v) => !v);
          }
        };
        window.addEventListener('keydown', handler);
        return () => window.removeEventListener('keydown', handler);
      }, []);
      return (
        <AdminQuickOpenDialog
          open={open}
          onOpenChange={setOpen}
          nodes={[SAMPLE_AGENT]}
          tables={[SAMPLE_TABLE]}
          onSelectNav={onSelectNav}
          onSelectNode={vi.fn()}
          onSelectTable={vi.fn()}
          onOpenDoctor={vi.fn()}
          onRefresh={vi.fn()}
        />
      );
    }

    render(<Harness />);
    expect(screen.queryByRole('dialog')).toBeNull();

    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Overview')).toBeInTheDocument();
    expect(within(dialog).getByText('Topology')).toBeInTheDocument();
    // Admin Quick Open must NOT expose User Space commands.
    expect(within(dialog).queryByText('Buckets')).toBeNull();
    expect(within(dialog).queryByText('Credentials')).toBeNull();

    const input = within(dialog).getByPlaceholderText(/Jump to views/i);
    await user.type(input, 'node-1');
    expect(within(dialog).getByText('node-1')).toBeInTheDocument();
  });

  it('opens UserQuickOpenDialog with only user commands and buckets (no admin commands)', async () => {
    const user = userEvent.setup();
    const onSelectNav = vi.fn();
    const onSelectBucket = vi.fn();

    render(
      <UserQuickOpenDialog
        open
        onOpenChange={vi.fn()}
        buckets={['media-bucket']}
        shares={[]}
        repos={[]}
        onSelectNav={onSelectNav}
        onSelectBucket={onSelectBucket}
        onSelectShare={vi.fn()}
        onSelectRepo={vi.fn()}
      />,
    );

    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Buckets')).toBeInTheDocument();
    expect(within(dialog).getByText('media-bucket')).toBeInTheDocument();
    // User Quick Open must NOT expose Admin views or Diagnostics commands.
    expect(within(dialog).queryByText('Overview')).toBeNull();
    expect(within(dialog).queryByText('Topology')).toBeNull();
    expect(within(dialog).queryByText(/Doctor/i)).toBeNull();

    await user.click(within(dialog).getByText('media-bucket'));
    expect(onSelectBucket).toHaveBeenCalledWith('media-bucket');
  });
});

describe('OverviewView 3-band visuals & DetailSheet', () => {
  it('renders 6 KPI cards, switchable Dual Line chart, 64-bucket histogram, 64-cell heatmap -> 452px DetailSheet, waterfall, 3 donut rings & workload mix', async () => {
    const user = userEvent.setup();

    function OverviewWithDetail() {
      const [detailTarget, setDetailTarget] = React.useState<DetailTarget | null>(null);
      const [detailOpen, setDetailOpen] = React.useState(false);

      return (
        <TooltipProvider>
          <OverviewView
            snapshot={FULL_CLUSTER_SNAPSHOT}
            telemetry={FULL_TELEMETRY}
            csrfToken="csrf"
            onOpenDetail={(target) => {
              setDetailTarget(target);
              setDetailOpen(true);
            }}
            onTriggerAdminOp={vi.fn()}
            onRefresh={vi.fn()}
            telemetrySync={LIVE_SYNC}
            onNavigate={vi.fn()}
          />
          <DetailSheet
            target={detailTarget}
            open={detailOpen}
            onOpenChange={setDetailOpen}
            onNodeAction={vi.fn()}
            onAskPilot={vi.fn()}
          />
        </TooltipProvider>
      );
    }

    const { container } = render(<OverviewWithDetail />);

    // 6 KPI cards
    expect(screen.getByText('Capacity used')).toBeInTheDocument();
    expect(screen.getByText('IOPS')).toBeInTheDocument();
    expect(screen.getByText('Throughput', { selector: 'div' })).toBeInTheDocument();
    expect(screen.getByText('p99 latency')).toBeInTheDocument();
    expect(screen.getByText('Cache hit rate')).toBeInTheDocument();
    expect(screen.getByText('Vector queries')).toBeInTheDocument();

    // Dual Line chart 15m -> 1h -> 6h switchable
    expect(screen.getByText(/12k ops\/s/)).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: '1h' }));
    await waitFor(() => expect(screen.getByText(/9\.5k ops\/s/)).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: '6h' }));
    await waitFor(() => expect(screen.getByText(/6\.2k ops\/s/)).toBeInTheDocument());

    // 64-bucket latency histogram
    const histSvg = screen.getByRole('img', { name: '64-bucket latency distribution histogram' });
    expect(histSvg.querySelectorAll('rect')).toHaveLength(64);

    // 64-cell Micro-Store heatmap
    expect(screen.getByText('64 / 64 Micro-Stores active')).toBeInTheDocument();
    const firstCellBtn = screen.getByRole('button', { name: 'Inspect node-1:disk-0' });
    expect(container.querySelectorAll('[aria-label^="Inspect node-1:disk-"]')).toHaveLength(64);

    // Capacity waterfall, 3 donut rings & workload mix (check before opening modal DetailSheet)
    expect(screen.getByText('Data Reduction Pipeline')).toBeInTheDocument();
    expect(screen.getByText('LRC(12,2,2) Physical')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Memory used' })).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Overlay pressure' })).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Scrub progress' })).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Workload mix stacked bar' })).toBeInTheDocument();

    // Clicking a cell opens the 452px right DetailSheet
    await user.click(firstCellBtn);
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveClass('max-w-[452px]');
    expect(within(dialog).getByText('device-00')).toBeInTheDocument();
    expect(within(dialog).getByText('Ask Pilot')).toBeInTheDocument();
  });

  it('falls back to latest read_write_series point for Throughput when node throughput is 0', () => {
    const zeroNodeTelemetry = {
      ...FULL_TELEMETRY,
      total_bandwidth_bps: 0,
      nodes: FULL_TELEMETRY.nodes.map((n) => ({
        ...n,
        throughput_read_bps: 0,
        throughput_write_bps: 0,
      })),
    };

    render(
      <TooltipProvider>
        <OverviewView
          snapshot={FULL_CLUSTER_SNAPSHOT}
          telemetry={zeroNodeTelemetry}
          csrfToken="csrf"
          onOpenDetail={vi.fn()}
          onTriggerAdminOp={vi.fn()}
          onRefresh={vi.fn()}
          telemetrySync={LIVE_SYNC}
          onNavigate={vi.fn()}
        />
      </TooltipProvider>,
    );

    expect(screen.getByText('450 MB/s')).toBeInTheDocument();
    expect(screen.getByText('300 MB/s read · 150 MB/s write')).toBeInTheDocument();
    expect(screen.queryByText('0 B/s read · 0 B/s write')).toBeNull();
  });
});

describe('PaginationBar', () => {
  it('slices pages, resets to page 1 on size change, and uses Radix Select with 5/10/25/50 options', async () => {
    const user = userEvent.setup();
    const items = Array.from({ length: 23 }, (_, i) => `item-${i + 1}`);

    function PagedHarness() {
      const [page, setPage] = React.useState(2);
      const [pageSize, setPageSize] = React.useState(10);
      const paged = paginateSlice(items, page, pageSize);

      return (
        <div>
          <ul data-testid="rows">
            {paged.rows.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
          <PaginationBar
            total={items.length}
            page={paged.window.page}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
          />
        </div>
      );
    }

    const { container } = render(<PagedHarness />);
    expect(container.querySelectorAll('select')).toHaveLength(0);
    expect(screen.getByText('Page 2 of 3')).toBeInTheDocument();
    expect(screen.getByText('item-11')).toBeInTheDocument();
    expect(screen.getByText('item-20')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('Page 3 of 3')).toBeInTheDocument();
    expect(screen.getByText('item-21')).toBeInTheDocument();

    // Open Radix Select for rows per page and select 5 -> resets to page 1
    await user.click(screen.getByRole('combobox', { name: 'Rows' }));
    for (const opt of ['5', '10', '25', '50']) {
      expect(screen.getByRole('option', { name: opt })).toBeInTheDocument();
    }
    await user.click(screen.getByRole('option', { name: '5' }));

    await waitFor(() => expect(screen.getByText('Page 1 of 5')).toBeInTheDocument());
    expect(screen.getByText('item-1')).toBeInTheDocument();
    expect(screen.queryByText('item-6')).toBeNull();
  });

  it('hides itself when every row fits at the smallest page size', () => {
    const noop = () => undefined;
    const { rerender } = render(
      <PaginationBar total={5} page={1} pageSize={10} onPageChange={noop} onPageSizeChange={noop} />,
    );
    expect(screen.queryByRole('navigation', { name: 'Table pagination' })).toBeNull();

    rerender(<PaginationBar total={6} page={1} pageSize={10} onPageChange={noop} onPageSizeChange={noop} />);
    expect(screen.getByRole('navigation', { name: 'Table pagination' })).toBeInTheDocument();
  });

  it('ViewErrorBoundary catches view errors, retries cleanly, and resets on route key change', async () => {
    const user = userEvent.setup();
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReset = vi.fn();
    let shouldThrow = true;

    function Bomb({ label }: { label: string }) {
      if (shouldThrow) {
        throw new Error('boom from view');
      }
      return <div>{label}</div>;
    }

    const { rerender } = render(
      <ViewErrorBoundary resetKey="admin:security" onReset={onReset}>
        <Bomb label="Security ok" />
      </ViewErrorBoundary>,
    );

    const alert = screen.getByRole('alert');
    expect(within(alert).getByText('View failed to render')).toBeInTheDocument();
    expect(within(alert).getByText('boom from view')).toBeInTheDocument();

    shouldThrow = false;
    await user.click(within(alert).getByRole('button', { name: 'Retry' }));
    expect(screen.getByText('Security ok')).toBeInTheDocument();
    expect(onReset).toHaveBeenCalledTimes(1);

    shouldThrow = true;
    rerender(
      <ViewErrorBoundary resetKey="admin:security" onReset={onReset}>
        <Bomb label="Security ok" />
      </ViewErrorBoundary>,
    );
    expect(screen.getByRole('alert')).toBeInTheDocument();

    shouldThrow = false;
    rerender(
      <ViewErrorBoundary resetKey="admin:overview" onReset={onReset}>
        <Bomb label="Overview ok" />
      </ViewErrorBoundary>,
    );
    expect(screen.getByText('Overview ok')).toBeInTheDocument();
    expect(onReset).toHaveBeenCalledTimes(1);
    consoleErr.mockRestore();
  });
});

describe('Lazy view recovery', () => {
  it.each([
    ['admin:security', '/console/#/admin/security', new TypeError('Network request failed')],
    ['user:files', '/console/user/#/files', 'Chunk unavailable'],
    ['user:tables', '/console/user/#/tables', null],
  ])('reloads the current route after a failed %s import', async (route, path, rejection) => {
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReset = vi.fn();
    const reload = vi.fn();
    const url = new URL(path, window.location.href).href;
    vi.stubGlobal('location', { href: url, reload });
    const load = vi.fn<() => Promise<{ default: () => React.ReactNode }>>()
      .mockRejectedValueOnce(rejection)
      .mockResolvedValue({ default: () => <div>View loaded</div> });
    const FailedView = lazyView(load);
    try {
      const { rerender, unmount } = render(
        <ViewErrorBoundary resetKey={route} onReset={onReset}>
          <React.Suspense fallback={<div>Loading</div>}>
            <FailedView />
          </React.Suspense>
        </ViewErrorBoundary>,
      );
      const alert = await screen.findByRole('alert');
      expect(within(alert).getByText('View failed to load')).toBeInTheDocument();
      expect(
        within(alert).getByText(
          rejection instanceof Error
            ? rejection.message
            : rejection ?? 'Reload the page to retry loading this view.',
        ),
      ).toBeInTheDocument();
      expect(within(alert).queryByRole('button', { name: 'Retry' })).toBeNull();
      expect(reload).not.toHaveBeenCalled();

      // Leaving the failed view still clears the local boundary.
      rerender(
        <ViewErrorBoundary resetKey="another-view" onReset={onReset}>
          <div>Another view</div>
        </ViewErrorBoundary>,
      );
      expect(screen.getByText('Another view')).toBeInTheDocument();
      rerender(
        <ViewErrorBoundary resetKey={route} onReset={onReset}>
          <React.Suspense fallback={<div>Loading</div>}>
            <FailedView />
          </React.Suspense>
        </ViewErrorBoundary>,
      );
      // The old React.lazy object retains its rejected promise across navigation.
      fireEvent.click(await screen.findByRole('button', { name: 'Reload page' }));
      expect(reload).toHaveBeenCalledExactlyOnceWith();
      expect(window.location.href).toBe(url);
      expect(onReset).not.toHaveBeenCalled();
      expect(load).toHaveBeenCalledTimes(1);

      // A document reload creates fresh lazy objects; simulate that in jsdom.
      unmount();
      const FreshView = lazyView(load);
      render(
        <ViewErrorBoundary resetKey={route} onReset={onReset}>
          <React.Suspense fallback={<div>Loading</div>}>
            <FreshView />
          </React.Suspense>
        </ViewErrorBoundary>,
      );
      expect(await screen.findByText('View loaded')).toBeInTheDocument();
      expect(load).toHaveBeenCalledTimes(2);
      expect(reload).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
      consoleErr.mockRestore();
    }
  });

  it('locally retries render errors even inside a successfully imported lazy view', async () => {
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {});
    const reload = vi.fn();
    vi.stubGlobal('location', { href: window.location.href, reload });
    const onReset = vi.fn();
    let shouldThrow = true;
    const load = vi.fn(async () => ({
      default: () => {
        if (shouldThrow) throw new Error('Failed to fetch dynamically imported module');
        return <div>View rendered</div>;
      },
    }));
    const LazyView = lazyView(load);
    try {
      render(
        <ViewErrorBoundary resetKey="admin:overview" onReset={onReset}>
          <React.Suspense fallback={<div>Loading</div>}>
            <LazyView />
          </React.Suspense>
        </ViewErrorBoundary>,
      );
      const alert = await screen.findByRole('alert');
      expect(within(alert).getByText('View failed to render')).toBeInTheDocument();
      expect(within(alert).queryByRole('button', { name: 'Reload page' })).toBeNull();
      shouldThrow = false;
      fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
      expect(screen.getByText('View rendered')).toBeInTheDocument();
      expect(onReset).toHaveBeenCalledTimes(1);
      expect(load).toHaveBeenCalledTimes(1);
      expect(reload).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
      consoleErr.mockRestore();
    }
  });
});
