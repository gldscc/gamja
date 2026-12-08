import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useConsolePolling, type UseConsolePollingOptions } from '@/hooks/useConsolePolling';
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

describe('lib/polling helpers', () => {
  it('detects AbortError across DOMException and plain error-like objects', () => {
    expect(isAbortError(new DOMException('aborted', 'AbortError'))).toBe(true);
    expect(isAbortError({ name: 'AbortError' })).toBe(true);
    expect(isAbortError(new Error('network'))).toBe(false);
    expect(isAbortError(null)).toBe(false);
    expect(isAbortError('AbortError')).toBe(false);
  });

  it('tracks monotonic sequence, reports non-abort errors, and swallows AbortError', async () => {
    const onSuccess = vi.fn();
    const onError = vi.fn();
    const fetcher = vi
      .fn<(signal: AbortSignal) => Promise<string>>()
      .mockRejectedValueOnce(new DOMException('cancelled', 'AbortError'))
      .mockRejectedValueOnce(new Error('backend down'))
      .mockResolvedValueOnce('recovered');

    const ctrl = createPollingController({ fetcher, onSuccess, onError });
    expect(ctrl.getSequence()).toBe(0);

    expect(await ctrl.run('single-flight')).toBe(false);
    expect(ctrl.getSequence()).toBe(1);
    expect(onError).not.toHaveBeenCalled();

    expect(await ctrl.run('single-flight')).toBe(false);
    expect(ctrl.getSequence()).toBe(2);
    expect(onError).toHaveBeenCalledTimes(1);
    expect((onError.mock.calls[0][0] as Error).message).toBe('backend down');

    expect(await ctrl.run('single-flight')).toBe(true);
    expect(ctrl.getSequence()).toBe(3);
    expect(onSuccess).toHaveBeenCalledWith('recovered');

    ctrl.abort();
    expect(ctrl.getSequence()).toBe(4);
    ctrl.dispose();
    expect(await ctrl.run('supersede')).toBe(false);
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
});
