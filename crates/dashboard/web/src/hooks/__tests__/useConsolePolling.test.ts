import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Session } from '@/lib/types';

const apiMocks = vi.hoisted(() => ({
  getCatalog: vi.fn(),
  getUserTables: vi.fn(),
  getShares: vi.fn(),
  getRegistry: vi.fn(),
  getUserVolumes: vi.fn(),
  getClusterSnapshot: vi.fn(),
  getOpsTelemetry: vi.fn(),
  getAutopilotStatus: vi.fn(),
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
    getClusterSnapshot: apiMocks.getClusterSnapshot,
    getOpsTelemetry: apiMocks.getOpsTelemetry,
    getAutopilotStatus: apiMocks.getAutopilotStatus,
  };
});

import { reportPreloadError, useConsolePolling } from '@/hooks/useConsolePolling';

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

describe('useConsolePolling Quick Open preload error observability', () => {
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
      useConsolePolling({
        phase: 'ready',
        session: TEST_SESSION,
        workspace: 'user',
        onSessionExpired: vi.fn(),
      }),
    );

    await waitFor(() => {
      expect(result.current.inventory.buckets).toEqual(['logs', 'media']);
      expect(result.current.inventory.repos).toEqual(['app/api']);
      expect(result.current.inventory.volumes).toHaveLength(1);
    });

    expect(result.current.inventory.tables).toEqual([]);
    expect(result.current.inventory.shares).toEqual([]);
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
      useConsolePolling({
        phase: 'ready',
        session: TEST_SESSION,
        workspace: 'user',
        onSessionExpired: vi.fn(),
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
});
