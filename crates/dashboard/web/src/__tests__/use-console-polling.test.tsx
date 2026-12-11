import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useConsolePolling, type UseConsolePollingOptions } from '@/hooks/useConsolePolling';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { useConsoleSession } from '@/hooks/useConsoleSession';
import { useUserInventory } from '@/hooks/useUserInventory';
import * as api from '@/lib/api';
import { createPollingController, isAbortError } from '@/lib/polling';
import {
  ADMIN_SESSION,
  CONFIGURED_AUTOPILOT_STATUS,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
  SAMPLE_TABLE,
  USER_SESSION,
} from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getClusterSnapshot: vi.fn(),
    getOpsTelemetry: vi.fn(),
    getAutopilotStatus: vi.fn(),
    getCatalog: vi.fn(),
    getUserTables: vi.fn(),
    getShares: vi.fn(),
    getRegistry: vi.fn(),
    getUserVolumes: vi.fn(),
  };
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

// Model fetch's abort rejection, including browsers that omit signal.reason.
function hangingFetch(_input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  return new Promise((_resolve, reject) => {
    const rejectAbort = () => reject(new DOMException('fetch aborted', 'AbortError'));
    if (init?.signal?.aborted) rejectAbort();
    else init?.signal?.addEventListener('abort', rejectAbort, { once: true });
  });
}

describe('request deadlines in console lifecycle hooks', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('fetch', vi.fn(hangingFetch));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('keeps superseded boot quiet but moves the current boot offline at its deadline', async () => {
    const onSessionReady = vi.fn();
    const { result } = renderHook(() => useConsoleSession({ onSessionReady }));
    expect(result.current.phase).toBe('booting');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(11_999);
      void result.current.boot();
    });
    // The previous boot was cancelled, not a failure of the new boot.
    expect(result.current.phase).toBe('booting');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(11_999);
    });
    expect(result.current.phase).toBe('booting');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(result.current.phase).toBe('offline');
    expect(result.current.loginError).toBe('');
    expect(onSessionReady).not.toHaveBeenCalled();
  });

  it.each([401, 403])('moves boot offline when auth status times out after HTTP %s', async (status) => {
    vi.mocked(fetch).mockResolvedValueOnce(new Response(null, { status }));
    const onSessionReady = vi.fn();
    const { result } = renderHook(() => useConsoleSession({ onSessionReady }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(fetch).toHaveBeenCalledWith('/auth/status', expect.anything());
    expect(result.current.phase).toBe('booting');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(12_000);
    });
    expect(result.current.phase).toBe('offline');
    expect(onSessionReady).not.toHaveBeenCalled();
  });

  it('keeps explicit action reset idle but reports current request deadlines as errors', async () => {
    const { result } = renderHook(() => useAsyncAction());
    const onError = vi.fn();
    const task = (signal: AbortSignal) => api.fetchJson('/test/action', { signal, timeoutMs: 250 });
    let cancelled!: ReturnType<typeof result.current.run>;
    act(() => {
      cancelled = result.current.run(task, { onError });
    });
    expect(result.current.status).toBe('running');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(249);
      result.current.reset();
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(await cancelled).toEqual({ ok: false, error: null, aborted: true });
    expect(result.current.status).toBe('idle');
    expect(onError).not.toHaveBeenCalled();

    let timedOut!: ReturnType<typeof result.current.run>;
    act(() => {
      timedOut = result.current.run(task, { onError });
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(249);
    });
    expect(result.current.status).toBe('running');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(await timedOut).toEqual({
      ok: false, error: 'Request timed out after 250 ms', aborted: false,
    });
    expect(result.current.status).toBe('error');
    expect(result.current.error).toBe('Request timed out after 250 ms');
    expect(onError).toHaveBeenCalledOnce();
    expect(onError).toHaveBeenCalledWith(
      expect.any(api.RequestTimeoutError), 'Request timed out after 250 ms',
    );
  });
});

describe('lib/polling helpers', () => {
  it('detects AbortError across DOMException and plain error-like objects', () => {
    expect(isAbortError(new DOMException('aborted', 'AbortError'))).toBe(true);
    expect(isAbortError({ name: 'AbortError' })).toBe(true);
    expect(isAbortError(new Error('network'))).toBe(false);
    expect(isAbortError(new api.RequestTimeoutError(250))).toBe(false);
    expect(isAbortError(null)).toBe(false);
    expect(isAbortError('AbortError')).toBe(false);
  });

  it('tracks monotonic sequence and reports failures from current un-aborted requests', async () => {
    const onSuccess = vi.fn();
    const onError = vi.fn();
    const abortError = new DOMException('Response body aborted', 'AbortError');
    const backendError = new Error('backend down');
    const fetcher = vi
      .fn<(signal: AbortSignal) => Promise<string>>()
      .mockImplementationOnce((signal) => {
        expect(signal.aborted).toBe(false);
        return Promise.reject(abortError);
      })
      .mockRejectedValueOnce(backendError)
      .mockResolvedValueOnce('recovered');

    const ctrl = createPollingController({ fetcher, onSuccess, onError });
    expect(ctrl.getSequence()).toBe(0);

    expect(await ctrl.run('single-flight')).toBe(false);
    expect(ctrl.getSequence()).toBe(1);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError).toHaveBeenNthCalledWith(1, abortError);

    expect(await ctrl.run('single-flight')).toBe(false);
    expect(ctrl.getSequence()).toBe(2);
    expect(onError).toHaveBeenCalledTimes(2);
    expect(onError).toHaveBeenNthCalledWith(2, backendError);

    expect(await ctrl.run('single-flight')).toBe(true);
    expect(ctrl.getSequence()).toBe(3);
    expect(onSuccess).toHaveBeenCalledWith('recovered');

    ctrl.abort();
    expect(ctrl.getSequence()).toBe(4);
    ctrl.dispose();
    expect(await ctrl.run('supersede')).toBe(false);
  });

  it('aborts its signal when fetcher rejects with a non-abort error', async () => {
    let capturedSignal: AbortSignal | undefined;
    const onError = vi.fn();
    const ctrl = createPollingController({
      fetcher: (signal) => {
        capturedSignal = signal;
        return Promise.reject(new Error('primary failed'));
      },
      onSuccess: vi.fn(),
      onError,
    });

    expect(await ctrl.run('single-flight')).toBe(false);
    expect(capturedSignal?.aborted).toBe(true);
    expect(ctrl.isInFlight()).toBe(false);
    expect(onError).toHaveBeenCalledTimes(1);
  });
});

describe('hooks/useConsolePolling', () => {
  let hiddenGetter: ReturnType<typeof vi.spyOn> | null = null;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getClusterSnapshot).mockResolvedValue(FULL_CLUSTER_SNAPSHOT);
    vi.mocked(api.getOpsTelemetry).mockResolvedValue(FULL_TELEMETRY);
    vi.mocked(api.getAutopilotStatus).mockResolvedValue(CONFIGURED_AUTOPILOT_STATUS);
    vi.mocked(api.getCatalog).mockResolvedValue({ buckets: ['ml-data'], prefixes: [], objects: [] });
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE] });
    vi.mocked(api.getShares).mockResolvedValue({
      shares: [{ id: 's1', name: 'team-files', host: 'nfs.local', port: 2049, read_only: false }],
    });
    vi.mocked(api.getRegistry).mockResolvedValue({
      configured: true,
      items: ['ml/inference', { reference: 'v1', digest: 'sha256:1', media_type: 'oci', manifest_bytes: 10 }],
    });
    vi.mocked(api.getUserVolumes).mockResolvedValue({
      volumes: [{ id: 'vol-1', pvc_name: 'pg', namespace: 'prod', capacity_bytes: 1024, tier: 'hot', mount_state: 'mounted' }],
    });
  });

  afterEach(() => {
    hiddenGetter?.mockRestore();
    hiddenGetter = null;
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('skips admin polling when phase is not ready, session is non-admin, or workspace is user', async () => {
    const onSessionExpired = vi.fn();
    const initialProps: UseConsolePollingOptions = {
      phase: 'booting',
      session: ADMIN_SESSION,
      workspace: 'admin',
      onSessionExpired,
    };
    const { rerender } = renderHook(
      (props: UseConsolePollingOptions) => useConsolePolling(props),
      { initialProps },
    );

    expect(api.getClusterSnapshot).not.toHaveBeenCalled();

    rerender({
      phase: 'ready',
      session: USER_SESSION,
      workspace: 'admin',
      onSessionExpired,
    });
    await act(async () => {
      await Promise.resolve();
    });
    expect(api.getClusterSnapshot).not.toHaveBeenCalled();
    expect(api.getCatalog).not.toHaveBeenCalled();

    rerender({
      phase: 'ready',
      session: ADMIN_SESSION,
      workspace: 'user',
      onSessionExpired,
    });
    await act(async () => {
      await Promise.resolve();
    });
    expect(api.getClusterSnapshot).not.toHaveBeenCalled();
    expect(api.getCatalog).not.toHaveBeenCalled();
  });

  it('polls admin state every 5s when visible and skips interval ticks while document.hidden is true', async () => {
    vi.useFakeTimers();
    let isHidden = false;
    hiddenGetter = vi.spyOn(document, 'hidden', 'get').mockImplementation(() => isHidden);

    const { result, unmount } = renderHook(() =>
      useConsolePolling({
        phase: 'ready',
        session: ADMIN_SESSION,
        workspace: 'admin',
        onSessionExpired: vi.fn(),
      }),
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(1);
    expect(result.current.clusterSnapshot?.cluster_id).toBe('gamja-prod');
    expect(result.current.telemetry?.total_iops).toBe(18500);
    expect(result.current.autopilotStatus?.mode).toBe('enabled');

    // Next 5s tick while visible fires second poll
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(2);

    // While hidden, interval ticks are skipped
    isHidden = true;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10000);
    });
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(2);

    // Becoming visible again resumes polling
    isHidden = false;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(3);

    unmount();
  });

  it.each([false, true])('marks admin poll deadline failures as errors (previous live data: %s)', async (previousLive) => {
    vi.useFakeTimers();
    hiddenGetter = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    vi.stubGlobal('fetch', vi.fn(hangingFetch));
    const requestSnapshot = (options?: api.RequestOptions) =>
      api.fetchJson<typeof FULL_CLUSTER_SNAPSHOT>('/console/api/cluster/snapshot', options);
    if (previousLive) {
      vi.mocked(api.getClusterSnapshot).mockResolvedValueOnce(FULL_CLUSTER_SNAPSHOT);
    } else {
      vi.mocked(api.getClusterSnapshot).mockImplementationOnce(requestSnapshot);
    }

    const onSessionExpired = vi.fn();
    const { result } = renderHook(() =>
      useConsolePolling({ phase: 'ready', session: ADMIN_SESSION, workspace: 'admin', onSessionExpired }),
    );
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    const previousSnapshot = result.current.clusterSnapshot;
    const previousSync = result.current.adminSync;
    expect(previousSync.status).toBe(previousLive ? 'live' : 'loading');

    if (previousLive) {
      vi.mocked(api.getClusterSnapshot).mockImplementationOnce(requestSnapshot);
      act(() => {
        void result.current.refreshAdminState();
      });
    }
    await act(async () => {
      await vi.advanceTimersByTimeAsync(11_999);
    });
    expect(result.current.adminSync).toBe(previousSync);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(result.current.clusterSnapshot).toBe(previousSnapshot);
    expect(result.current.adminSync).toEqual({
      status: 'error',
      updatedAt: previousSync.updatedAt,
      error: expect.any(api.RequestTimeoutError),
    });
    expect(api.classifyLoadError(result.current.adminSync.error)).toBe('network');
    expect(onSessionExpired).not.toHaveBeenCalled();

    // A successful refresh recovers; explicit disposal of the next pending
    // refresh must leave the recovered live state untouched.
    await act(async () => {
      await result.current.refreshAdminState();
    });
    const recoveredSync = result.current.adminSync;
    expect(recoveredSync.status).toBe('live');
    vi.mocked(api.getClusterSnapshot).mockImplementationOnce(requestSnapshot);
    act(() => {
      void result.current.refreshAdminState();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(11_999);
      result.current.disposeAdminPolling();
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(result.current.adminSync).toBe(recoveredSync);
    expect(onSessionExpired).not.toHaveBeenCalled();
  });

  it('tolerates partial telemetry/autopilot failures while still committing clusterSnapshot', async () => {
    vi.mocked(api.getOpsTelemetry).mockRejectedValue(new Error('telemetry offline'));
    vi.mocked(api.getAutopilotStatus).mockRejectedValue(new api.ApiError(503));

    const { result } = renderHook(() =>
      useConsolePolling({
        phase: 'ready',
        session: ADMIN_SESSION,
        workspace: 'admin',
        onSessionExpired: vi.fn(),
      }),
    );

    await waitFor(() => {
      expect(result.current.clusterSnapshot?.cluster_id).toBe('gamja-prod');
    });
    expect(result.current.telemetry).toBeNull();
    expect(result.current.autopilotStatus).toBeNull();
  });

  it('invokes onSessionExpired on 401/403 from getClusterSnapshot but ignores 500', async () => {
    const onSessionExpired = vi.fn();
    vi.mocked(api.getClusterSnapshot)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockRejectedValueOnce(new api.ApiError(401))
      .mockRejectedValueOnce(new api.ApiError(403));

    const { result } = renderHook(() =>
      useConsolePolling({
        phase: 'ready',
        session: ADMIN_SESSION,
        workspace: 'admin',
        onSessionExpired,
      }),
    );

    await waitFor(() => expect(api.getClusterSnapshot).toHaveBeenCalledTimes(1));
    expect(onSessionExpired).not.toHaveBeenCalled();

    await act(async () => {
      await result.current.refreshAdminState();
    });
    expect(onSessionExpired).toHaveBeenCalledTimes(1);

    await act(async () => {
      await result.current.refreshAdminState();
    });
    expect(onSessionExpired).toHaveBeenCalledTimes(2);
  });

  it('preloads user inventory, filters non-string registry items, and tolerates partial failures', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const tablesErr = new Error('tables unavailable');
    const volumesErr = new api.ApiError(403);
    vi.mocked(api.getUserTables).mockRejectedValueOnce(tablesErr);
    vi.mocked(api.getUserVolumes).mockRejectedValueOnce(volumesErr);

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: USER_SESSION,
      }),
    );

    await waitFor(() => {
      expect(result.current.inventory.buckets).toEqual(['ml-data']);
      expect(result.current.inventory.shares).toHaveLength(1);
      expect(result.current.inventory.repos).toEqual(['ml/inference']);
    });
    expect(result.current.inventory.tables).toEqual([]);
    expect(result.current.inventory.volumes).toEqual([]);
    expect(warnSpy).toHaveBeenCalledWith(
      '[console] Quick Open preload failed for tables:',
      tablesErr,
    );
    expect(warnSpy).toHaveBeenCalledWith(
      '[console] Quick Open preload failed for volumes:',
      volumesErr,
    );
    warnSpy.mockRestore();
  });

  it('reports inventory preload deadlines but not cancelled preloads', async () => {
    vi.useFakeTimers();
    vi.stubGlobal('fetch', vi.fn(hangingFetch));
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const requestTables = (options?: api.RequestOptions) =>
        api.fetchJson<{ tables: (typeof SAMPLE_TABLE)[] }>('/test/tables', options);
      vi.mocked(api.getUserTables).mockImplementation(requestTables);
      const { rerender } = renderHook(
        ({ active }) => useUserInventory({
          phase: active ? 'ready' : 'booting',
          session: USER_SESSION,
        }),
        { initialProps: { active: true } },
      );
      await act(async () => {
        await vi.advanceTimersByTimeAsync(12_000);
      });
      expect(warnSpy).toHaveBeenCalledOnce();
      expect(warnSpy).toHaveBeenCalledWith(
        '[console] Quick Open preload failed for tables:',
        expect.any(api.RequestTimeoutError),
      );

      rerender({ active: false });
      rerender({ active: true });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(11_999);
      });
      rerender({ active: false });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1);
      });
      expect(warnSpy).toHaveBeenCalledOnce();
    } finally {
      warnSpy.mockRestore();
    }
  });

  it('supports disposeAdminPolling and clearAdminData lifecycle helpers', async () => {
    const { result } = renderHook(() =>
      useConsolePolling({
        phase: 'ready',
        session: ADMIN_SESSION,
        workspace: 'admin',
        onSessionExpired: vi.fn(),
      }),
    );

    await waitFor(() => {
      expect(result.current.clusterSnapshot).not.toBeNull();
    });

    act(() => {
      result.current.disposeAdminPolling();
      result.current.clearAdminData();
    });

    expect(result.current.clusterSnapshot).toBeNull();
    expect(result.current.telemetry).toBeNull();
    expect(result.current.autopilotStatus).toBeNull();

    // Refresh after dispose is a safe no-op
    const callsBefore = vi.mocked(api.getClusterSnapshot).mock.calls.length;
    await act(async () => {
      await result.current.refreshAdminState();
    });
    expect(vi.mocked(api.getClusterSnapshot).mock.calls.length).toBe(callsBefore);
  });

  it('commits primary clusterSnapshot immediately without awaiting slow secondary sources', async () => {
    const slowTelemetry = deferred<typeof FULL_TELEMETRY>();
    const slowAutopilot = deferred<typeof CONFIGURED_AUTOPILOT_STATUS>();
    vi.mocked(api.getOpsTelemetry).mockReturnValueOnce(slowTelemetry.promise);
    vi.mocked(api.getAutopilotStatus).mockReturnValueOnce(slowAutopilot.promise);

    const { result } = renderHook(() =>
      useConsolePolling({
        phase: 'ready',
        session: ADMIN_SESSION,
        workspace: 'admin',
        onSessionExpired: vi.fn(),
      }),
    );

    await waitFor(() => {
      expect(result.current.clusterSnapshot?.cluster_id).toBe('gamja-prod');
      expect(result.current.adminSync.status).toBe('live');
    });
    expect(result.current.telemetry).toBeNull();
    expect(result.current.telemetrySync.status).toBe('loading');
    expect(result.current.autopilotStatus).toBeNull();
    expect(result.current.autopilotSync.status).toBe('loading');

    await act(async () => {
      slowTelemetry.resolve(FULL_TELEMETRY);
      slowAutopilot.reject(new api.ApiError(503));
      await Promise.resolve();
    });
    expect(result.current.telemetry?.total_iops).toBe(18500);
    expect(result.current.telemetrySync.status).toBe('live');
    expect(result.current.autopilotStatus).toBeNull();
    expect(result.current.autopilotSync.status).toBe('error');
    expect(result.current.adminSync.status).toBe('live');
  });

  it('bounds periodic concurrency per source across primary failures and cancels prior work on manual supersede', async () => {
    vi.useFakeTimers();
    hiddenGetter = vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);

    const tel1 = deferred<typeof FULL_TELEMETRY>();
    const tel2 = deferred<typeof FULL_TELEMETRY>();
    const ap1 = deferred<typeof CONFIGURED_AUTOPILOT_STATUS>();
    const ap2 = deferred<typeof CONFIGURED_AUTOPILOT_STATUS>();
    const telSignals: AbortSignal[] = [];
    const apSignals: AbortSignal[] = [];

    vi.mocked(api.getClusterSnapshot)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValue(FULL_CLUSTER_SNAPSHOT);
    vi.mocked(api.getOpsTelemetry)
      .mockImplementationOnce((_w, opts) => {
        if (opts?.signal) telSignals.push(opts.signal);
        return tel1.promise;
      })
      .mockImplementationOnce((_w, opts) => {
        if (opts?.signal) telSignals.push(opts.signal);
        return tel2.promise;
      });
    vi.mocked(api.getAutopilotStatus)
      .mockImplementationOnce((opts) => {
        if (opts?.signal) apSignals.push(opts.signal);
        return ap1.promise;
      })
      .mockImplementationOnce((opts) => {
        if (opts?.signal) apSignals.push(opts.signal);
        return ap2.promise;
      });

    const { result, unmount } = renderHook(() =>
      useConsolePolling({
        phase: 'ready',
        session: ADMIN_SESSION,
        workspace: 'admin',
        onSessionExpired: vi.fn(),
      }),
    );

    await act(async () => {
      await Promise.resolve();
    });
    expect(result.current.adminSync.status).toBe('error');
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(1);
    expect(api.getOpsTelemetry).toHaveBeenCalledTimes(1);
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(1);

    // Next 5s periodic tick retries the failed snapshot without overlapping in-flight secondaries.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(2);
    expect(result.current.adminSync.status).toBe('live');
    expect(api.getOpsTelemetry).toHaveBeenCalledTimes(1);
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(1);
    expect(telSignals[0]?.aborted).toBe(false);
    expect(apSignals[0]?.aborted).toBe(false);

    // Manual refresh supersedes and aborts the still-pending secondary requests.
    let refreshPromise!: Promise<void>;
    act(() => {
      refreshPromise = result.current.refreshAdminState();
    });
    expect(telSignals[0]?.aborted).toBe(true);
    expect(apSignals[0]?.aborted).toBe(true);
    expect(api.getOpsTelemetry).toHaveBeenCalledTimes(2);
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(2);

    await act(async () => {
      tel2.resolve({ ...FULL_TELEMETRY, total_iops: 42000 });
      ap2.resolve(CONFIGURED_AUTOPILOT_STATUS);
      tel1.resolve({ ...FULL_TELEMETRY, total_iops: 999 });
      ap1.reject(new Error('late stale error'));
      await refreshPromise;
    });
    expect(result.current.telemetry?.total_iops).toBe(42000);
    expect(result.current.telemetrySync.status).toBe('live');
    expect(result.current.autopilotSync.status).toBe('live');
    unmount();
  });

  it('preserves independent good results when either primary or secondary fails on a later poll', async () => {
    const { result } = renderHook(() =>
      useConsolePolling({
        phase: 'ready',
        session: ADMIN_SESSION,
        workspace: 'admin',
        onSessionExpired: vi.fn(),
      }),
    );

    await waitFor(() => {
      expect(result.current.adminSync.status).toBe('live');
      expect(result.current.telemetrySync.status).toBe('live');
      expect(result.current.autopilotSync.status).toBe('live');
    });
    const firstAdminUpdatedAt = result.current.adminSync.updatedAt;

    // Primary fails while telemetry succeeds with fresh data.
    vi.mocked(api.getClusterSnapshot).mockRejectedValueOnce(new api.ApiError(500));
    vi.mocked(api.getOpsTelemetry).mockResolvedValueOnce({ ...FULL_TELEMETRY, total_iops: 25000 });
    await act(async () => {
      await result.current.refreshAdminState();
    });
    expect(result.current.clusterSnapshot?.cluster_id).toBe('gamja-prod');
    expect(result.current.adminSync.status).toBe('error');
    expect(result.current.adminSync.updatedAt).toBe(firstAdminUpdatedAt);
    expect(result.current.telemetry?.total_iops).toBe(25000);
    expect(result.current.telemetrySync.status).toBe('live');
    expect(result.current.autopilotSync.status).toBe('live');
  });
});
