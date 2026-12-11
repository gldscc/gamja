import { act, renderHook, waitFor } from '@testing-library/react';
import * as React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import type { Session, TableOverviewView } from '@/lib/types';

const apiMocks = vi.hoisted(() => ({
  getCatalog: vi.fn(),
  getUserTables: vi.fn(),
  getShares: vi.fn(),
  getRegistry: vi.fn(),
  getUserVolumes: vi.fn(),
  getUserUsage: vi.fn(),
  containerCommand: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getCatalog: apiMocks.getCatalog,
    getUserTables: apiMocks.getUserTables,
    getShares: apiMocks.getShares,
    getRegistry: apiMocks.getRegistry,
    getUserVolumes: apiMocks.getUserVolumes,
    getUserUsage: apiMocks.getUserUsage,
    containerCommand: apiMocks.containerCommand,
  };
});

import { reportPreloadError, useUserInventory } from '@/hooks/useUserInventory';
import { useBucketsView } from '@/views/user/useBucketsView';

const TEST_SESSION: Session = {
  principal: 'alice',
  provider: 'local',
  role: 'user',
  permissions_revision: 'rev-1',
  viewer_range: null,
  is_admin: false,
  csrf_token: 'csrf-test',
  expires_at: 4_102_444_800,
};

function makeAbortError(): Error {
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  return err;
}

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function wrapper({ children }: { children: React.ReactNode }) {
  return React.createElement(NotificationProvider, null, children);
}

describe('useUserInventory Quick Open preload error observability', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.clearAllMocks();
  });

  it('logs warnings for non-abort preload errors while ignoring AbortError and preserving partial results', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const tablesError = new Error('503 table gateway unavailable');

    apiMocks.getCatalog.mockResolvedValue({ buckets: ['logs', 'media'] });
    apiMocks.getUserTables.mockRejectedValue(tablesError);
    apiMocks.getShares.mockRejectedValue(makeAbortError());
    apiMocks.getRegistry.mockResolvedValue({ items: ['app/api'] });
    apiMocks.getUserVolumes.mockResolvedValue({
      volumes: [{ id: 'vol-1', name: 'data', size_bytes: 1024, status: 'detached' }],
    });

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    await waitFor(() => {
      expect(result.current.inventory.buckets).toEqual(['logs', 'media']);
      expect(result.current.inventory.repos).toEqual(['app/api']);
      expect(result.current.inventory.volumes).toHaveLength(1);
      expect(result.current.inventoryState.tables.status).toBe('error');
    });

    expect(result.current.inventory.tables).toEqual([]);
    expect(result.current.inventoryState.tables.error).toBe(tablesError);
    expect(result.current.inventory.shares).toEqual([]);
    expect(result.current.inventoryState.shares.status).toBe('idle');
    expect(result.current.inventoryState.shares.error).toBeNull();
    expect(result.current.inventoryState.buckets).toEqual({
      status: 'ready',
      items: ['logs', 'media'],
      error: null,
    });
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledWith(
      '[console] Quick Open preload failed for tables:',
      tablesError,
    );
  });

  it('does not log warnings when preloads abort on unmount', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    const pendingRejects: Array<(reason?: unknown) => void> = [];
    const defer = () =>
      new Promise<never>((_resolve, reject) => {
        pendingRejects.push(reject);
      });

    apiMocks.getCatalog.mockImplementation(defer);
    apiMocks.getUserTables.mockImplementation(defer);
    apiMocks.getShares.mockImplementation(defer);
    apiMocks.getRegistry.mockImplementation(defer);
    apiMocks.getUserVolumes.mockImplementation(defer);

    const { unmount } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    unmount();

    await act(async () => {
      for (const reject of pendingRejects) {
        reject(makeAbortError());
      }
      await Promise.resolve();
    });

    expect(warnSpy).not.toHaveBeenCalled();
  });

  it('reportPreloadError ignores aborted signals and AbortError instances', () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const live = new AbortController();
    const aborted = new AbortController();
    aborted.abort();

    reportPreloadError('buckets', makeAbortError(), live.signal);
    reportPreloadError('buckets', new Error('late failure'), aborted.signal);
    expect(warnSpy).not.toHaveBeenCalled();

    const realErr = new Error('network timeout');
    reportPreloadError('buckets', realErr, live.signal);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledWith(
      '[console] Quick Open preload failed for buckets:',
      realErr,
    );
  });

  it('prevents an older startup preload from overwriting a newer page update', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const startupCatalog = createDeferred<{ buckets: string[] }>();
    const startupTables = createDeferred<{ tables: TableOverviewView[] }>();
    let bucketSignal: AbortSignal | undefined;
    let tableSignal: AbortSignal | undefined;

    apiMocks.getCatalog.mockImplementation((_params, opts?: { signal?: AbortSignal }) => {
      bucketSignal = opts?.signal;
      return startupCatalog.promise;
    });
    apiMocks.getUserTables.mockImplementation((opts?: { signal?: AbortSignal }) => {
      tableSignal = opts?.signal;
      return startupTables.promise;
    });
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockResolvedValue({ volumes: [] });

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    expect(bucketSignal?.aborted).toBe(false);
    expect(tableSignal?.aborted).toBe(false);

    // Page update arrives with authoritative list before startup preload settles.
    act(() => {
      result.current.inventorySetters.onBucketsLoaded(['alpha', 'beta']);
    });

    expect(result.current.inventory.buckets).toEqual(['alpha', 'beta']);
    expect(result.current.inventoryState.buckets).toEqual({
      status: 'ready',
      items: ['alpha', 'beta'],
      error: null,
    });
    // Only the superseded buckets preload is aborted; sibling collections remain active.
    expect(bucketSignal?.aborted).toBe(true);
    expect(tableSignal?.aborted).toBe(false);

    // Older startup preload resolves late (ignoring AbortSignal); must be dropped.
    await act(async () => {
      startupCatalog.resolve({ buckets: ['stale-only'] });
      await Promise.resolve();
    });

    expect(result.current.inventory.buckets).toEqual(['alpha', 'beta']);
    expect(result.current.inventoryState.buckets).toEqual({
      status: 'ready',
      items: ['alpha', 'beta'],
      error: null,
    });

    // Sibling collection (tables) still settles independently.
    const tableRow = { name: 'orders', partition_count: 1 } as TableOverviewView;
    await act(async () => {
      startupTables.resolve({ tables: [tableRow] });
      await Promise.resolve();
    });

    expect(result.current.inventory.tables).toEqual([tableRow]);
    expect(result.current.inventoryState.tables).toEqual({
      status: 'ready',
      items: [tableRow],
      error: null,
    });
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it('ignores late errors from a superseded preload and clears errors on page recovery', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const startupCatalog = createDeferred<{ buckets: string[] }>();
    const tablesError = new Error('503 tables unavailable');

    apiMocks.getCatalog.mockReturnValue(startupCatalog.promise);
    apiMocks.getUserTables.mockRejectedValue(tablesError);
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockResolvedValue({ volumes: [] });

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    await waitFor(() => {
      expect(result.current.inventoryState.tables.status).toBe('error');
      expect(result.current.inventoryState.shares.status).toBe('ready');
    });

    // Independent observability: empty shares is 'ready', failed tables is 'error'.
    expect(result.current.inventoryState.shares).toEqual({
      status: 'ready',
      items: [],
      error: null,
    });
    expect(result.current.inventoryState.tables).toEqual({
      status: 'error',
      items: [],
      error: tablesError,
    });

    // Commit buckets from page, then reject the older buckets preload with a non-abort error.
    act(() => {
      result.current.inventorySetters.onBucketsLoaded(['fresh']);
    });
    await act(async () => {
      startupCatalog.reject(new Error('late stale catalog error'));
      await Promise.resolve();
    });

    expect(result.current.inventoryState.buckets).toEqual({
      status: 'ready',
      items: ['fresh'],
      error: null,
    });
    // Only the tables preload error should have been logged.
    expect(warnSpy).toHaveBeenCalledTimes(1);

    // Page update for tables clears the preload error and publishes authoritative items.
    const recoveredTable = { name: 'events', partition_count: 2 } as TableOverviewView;
    act(() => {
      result.current.inventorySetters.onTablesLoaded([recoveredTable]);
    });
    expect(result.current.inventoryState.tables).toEqual({
      status: 'ready',
      items: [recoveredTable],
      error: null,
    });
  });

  it('keeps Quick Open inventory and useBucketsView in agreement across slow startup preload and refresh', async () => {
    const startupCatalog = createDeferred<{ buckets: string[] }>();
    const pageInitialCatalog = createDeferred<{ buckets: string[] }>();
    const pageRefreshCatalog = createDeferred<{ buckets: string[] }>();

    let catalogCalls = 0;
    apiMocks.getCatalog.mockImplementation(() => {
      catalogCalls += 1;
      if (catalogCalls === 1) return startupCatalog.promise;
      if (catalogCalls === 2) return pageInitialCatalog.promise;
      return pageRefreshCatalog.promise;
    });
    apiMocks.getUserTables.mockResolvedValue({ tables: [] });
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockResolvedValue({ volumes: [] });
    apiMocks.getUserUsage.mockResolvedValue({ total_bytes: 0, object_count: 0 });
    apiMocks.containerCommand.mockResolvedValue({ containers: [], can_create: true });

    const { result } = renderHook(
      () => {
        const inv = useUserInventory({ phase: 'ready', session: TEST_SESSION });
        const view = useBucketsView({
          csrfToken: TEST_SESSION.csrf_token,
          selectedBucket: null,
          onBucketsLoaded: inv.inventorySetters.onBucketsLoaded,
        });
        return { inv, view };
      },
      { wrapper },
    );

    // Both useUserInventory (call 1) and useBucketsView (call 2) start loading on mount.
    expect(catalogCalls).toBe(2);

    // Resolve the newer page request first, then resolve the older startup preload later.
    await act(async () => {
      pageInitialCatalog.resolve({ buckets: ['page-a', 'page-b'] });
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(result.current.view.buckets).toEqual(['page-a', 'page-b']);
      expect(result.current.inv.inventory.buckets).toEqual(['page-a', 'page-b']);
    });

    // Older startup preload resolves after the page update; it must NOT overwrite Quick Open.
    await act(async () => {
      startupCatalog.resolve({ buckets: ['stale-startup'] });
      await Promise.resolve();
    });

    expect(result.current.view.buckets).toEqual(['page-a', 'page-b']);
    expect(result.current.inv.inventory.buckets).toEqual(['page-a', 'page-b']);

    // Subsequent refresh updates both the page view and Quick Open inventory in lockstep.
    let refreshLoad!: Promise<void>;
    act(() => {
      refreshLoad = result.current.view.loadBuckets();
    });
    await act(async () => {
      pageRefreshCatalog.resolve({ buckets: ['page-a', 'page-b', 'page-c'] });
      await refreshLoad;
    });

    expect(result.current.view.buckets).toEqual(['page-a', 'page-b', 'page-c']);
    expect(result.current.inv.inventory.buckets).toEqual(['page-a', 'page-b', 'page-c']);
  });

  it('resets inventory state when session ends', async () => {
    apiMocks.getCatalog.mockResolvedValue({ buckets: ['alpha'] });
    apiMocks.getUserTables.mockResolvedValue({ tables: [] });
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockResolvedValue({ volumes: [] });

    const { result, rerender } = renderHook(
      ({ phase, session }: { phase: 'ready' | 'login'; session: Session | null }) =>
        useUserInventory({ phase, session }),
      {
        initialProps: {
          phase: 'ready' as 'ready' | 'login',
          session: TEST_SESSION as Session | null,
        },
      },
    );

    await waitFor(() => {
      expect(result.current.inventory.buckets).toEqual(['alpha']);
    });

    rerender({ phase: 'login', session: null });

    expect(result.current.inventory.buckets).toEqual([]);
    expect(result.current.inventoryState.buckets).toEqual({
      status: 'idle',
      items: [],
      error: null,
    });
  });
});
