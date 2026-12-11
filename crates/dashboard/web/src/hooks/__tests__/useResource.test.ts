import * as React from 'react';
import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, RequestTimeoutError } from '@/lib/api';
import { useResource } from '../useResource';

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('useResource', () => {
  it('starts loading and becomes ready with data and a timestamp', async () => {
    const load = vi.fn().mockResolvedValue(['a']);
    const { result } = renderHook(() => useResource(load, []));

    expect(result.current.status).toBe('loading');
    expect(result.current.refreshing).toBe(true);
    expect(result.current.data).toBeUndefined();

    await waitFor(() => expect(result.current.status).toBe('ready'));
    expect(result.current.data).toEqual(['a']);
    expect(result.current.error).toBeNull();
    expect(result.current.updatedAt).toEqual(expect.any(Number));
    expect(result.current.refreshing).toBe(false);
  });

  it('surfaces a first-load failure as an error without data', async () => {
    const { result } = renderHook(() => useResource(() => Promise.reject(new ApiError(503)), []));

    await waitFor(() => expect(result.current.status).toBe('error'));
    expect(result.current.error).toBeInstanceOf(ApiError);
    expect(result.current.data).toBeUndefined();
    expect(result.current.updatedAt).toBeNull();
  });

  it('surfaces an unsolicited AbortError on first load without leaving the resource refreshing', async () => {
    const pending = deferred<string>();
    const error = Object.assign(new Error('Response body aborted'), { name: 'AbortError' });
    const load = vi.fn((_options: { signal: AbortSignal }) => pending.promise);
    const { result } = renderHook(() => useResource(load, []));

    expect(result.current).toMatchObject({ status: 'loading', refreshing: true });
    expect(load.mock.calls[0][0].signal.aborted).toBe(false);
    await act(async () => {
      pending.reject(error);
      await expect(pending.promise).rejects.toBe(error);
    });

    expect(result.current).toMatchObject({
      status: 'error',
      data: undefined,
      updatedAt: null,
      refreshing: false,
    });
    expect(result.current.error).toBe(error);
  });

  it('keeps the previous data and timestamp when a refresh fails, then recovers on retry', async () => {
    const load = vi
      .fn<() => Promise<number>>()
      .mockResolvedValueOnce(1)
      .mockRejectedValueOnce(new ApiError(500))
      .mockResolvedValueOnce(2);
    const { result } = renderHook(() => useResource(load, []));
    await waitFor(() => expect(result.current.status).toBe('ready'));
    const firstUpdatedAt = result.current.updatedAt;

    await act(() => result.current.reload());
    expect(result.current.status).toBe('error');
    expect(result.current.data).toBe(1);
    expect(result.current.updatedAt).toBe(firstUpdatedAt);
    expect(result.current.error).toBeInstanceOf(ApiError);

    await act(() => result.current.reload());
    expect(result.current.status).toBe('ready');
    expect(result.current.data).toBe(2);
    expect(result.current.error).toBeNull();
  });

  it('normalizes non-Error rejections', async () => {
    const { result } = renderHook(() => useResource(() => Promise.reject('boom'), []));
    await waitFor(() => expect(result.current.status).toBe('error'));
    expect(result.current.error).toBeInstanceOf(Error);
  });

  it('reloads when deps change and ignores the superseded response', async () => {
    const first = deferred<string>();
    const second = deferred<string>();
    const load = vi.fn((key: number) => (key === 1 ? first.promise : second.promise));
    const { result, rerender } = renderHook(({ key }) => useResource(() => load(key), [key]), {
      initialProps: { key: 1 },
    });

    rerender({ key: 2 });
    await act(async () => {
      second.resolve('second');
      await second.promise;
    });
    await act(async () => {
      first.resolve('first');
      await first.promise;
    });

    expect(load).toHaveBeenCalledTimes(2);
    expect(result.current.data).toBe('second');
  });

  it('applies local mutations to the loaded data', async () => {
    const { result } = renderHook(() => useResource(() => Promise.resolve([1]), []));
    await waitFor(() => expect(result.current.status).toBe('ready'));

    act(() => result.current.mutate((prev) => [...(prev ?? []), 2]));
    expect(result.current.data).toEqual([1, 2]);
  });

  it('replaces local mutations on reload settlement by default when no reconciler is provided', async () => {
    const pendingReload = deferred<number[]>();
    const load = vi
      .fn<() => Promise<number[]>>()
      .mockResolvedValueOnce([1])
      .mockReturnValueOnce(pendingReload.promise);
    const { result } = renderHook(() => useResource(load, []));
    await waitFor(() => expect(result.current.status).toBe('ready'));

    const reloadPromise = act(async () => {
      void result.current.reload();
    });
    await reloadPromise;
    expect(result.current.refreshing).toBe(true);

    act(() => result.current.mutate((prev) => [...(prev ?? []), 99]));
    expect(result.current.data).toEqual([1, 99]);

    await act(async () => {
      pendingReload.resolve([1, 2]);
      await pendingReload.promise;
    });

    expect(result.current.data).toEqual([1, 2]);
    expect(result.current.refreshing).toBe(false);
  });

  it('reconciles in-flight reload settlement with mutations applied during the load', async () => {
    const pendingReload = deferred<number[]>();
    const load = vi
      .fn<() => Promise<number[]>>()
      .mockResolvedValueOnce([2, 1])
      .mockReturnValueOnce(pendingReload.promise);
    const reconcile = (prev: number[] | undefined, loaded: number[]) =>
      [...new Set([...(prev ?? []), ...loaded])].sort((a, b) => b - a);

    const { result } = renderHook(() => useResource(load, [], { reconcile }));
    await waitFor(() => expect(result.current.status).toBe('ready'));
    expect(result.current.data).toEqual([2, 1]);

    act(() => {
      void result.current.reload();
    });
    expect(result.current.refreshing).toBe(true);

    // Streamed update arrives after reload started.
    act(() => result.current.mutate((prev) => [4, ...(prev ?? [])]));
    expect(result.current.data).toEqual([4, 2, 1]);

    // Reload settles with an older snapshot (seqs 3, 2, 1) that predates seq 4.
    await act(async () => {
      pendingReload.resolve([3, 2, 1]);
      await pendingReload.promise;
    });

    expect(result.current.status).toBe('ready');
    expect(result.current.refreshing).toBe(false);
    expect(result.current.data).toEqual([4, 3, 2, 1]);
  });

  it('invalidates only an active affected identity using its latest committed loader', async () => {
    const load = vi.fn(async (key: string, revision: number) => `${key}-${revision}`);
    const { result, rerender, unmount } = renderHook(
      ({ key, revision }) => useResource(() => load(key, revision), [revision], { key }),
      { initialProps: { key: 'A', revision: 0 } },
    );
    await waitFor(() => expect(result.current.data).toBe('A-0'));
    const oldScope = result.current.scope;

    rerender({ key: 'B', revision: 1 });
    await waitFor(() => expect(result.current.data).toBe('B-1'));
    await act(() => oldScope.invalidate());
    expect(load.mock.calls).toEqual([
      ['A', 0],
      ['B', 1],
    ]);

    rerender({ key: 'A', revision: 2 });
    await waitFor(() => expect(result.current.data).toBe('A-2'));
    expect(oldScope.isCurrent()).toBe(false);
    expect(result.current.scope.isCurrent()).toBe(true);
    await act(() => oldScope.invalidate());
    expect(load.mock.calls).toEqual([
      ['A', 0],
      ['B', 1],
      ['A', 2],
      ['A', 2],
    ]);
    expect(result.current.data).toBe('A-2');

    const activeScope = result.current.scope;
    unmount();
    expect(activeScope.isCurrent()).toBe(false);
    await oldScope.invalidate();
    expect(load).toHaveBeenCalledTimes(4);
  });

  it('matches the committed identity when an affected key is not known at submission', async () => {
    const load = vi.fn(async (key: string) => key);
    const { result, rerender, unmount } = renderHook(
      ({ key }) => useResource(() => load(key), [], { key }),
      { initialProps: { key: 'user:A' } },
    );
    await waitFor(() => expect(result.current.data).toBe('user:A'));
    const submission = result.current.scope;
    const affectsKey = (key: string | undefined) => key?.startsWith('user:') ?? false;

    rerender({ key: 'user:B' });
    await waitFor(() => expect(result.current.data).toBe('user:B'));
    await act(() => submission.invalidate(affectsKey));
    expect(load.mock.calls).toEqual([['user:A'], ['user:B'], ['user:B']]);

    rerender({ key: 'admin:B' });
    await waitFor(() => expect(result.current.data).toBe('admin:B'));
    await act(() => submission.invalidate(affectsKey));
    expect(load).toHaveBeenCalledTimes(4);

    unmount();
    await submission.invalidate(affectsKey);
    expect(load).toHaveBeenCalledTimes(4);
  });

  it('does not update state after unmount', async () => {
    const pending = deferred<string>();
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const { result, unmount } = renderHook(() => useResource(() => pending.promise, []));
    const before = result.current;

    unmount();
    await act(async () => {
      pending.resolve('late');
      await pending.promise;
    });

    expect(result.current).toBe(before);
    expect(errorSpy).not.toHaveBeenCalled();
    errorSpy.mockRestore();
  });
});

// Model base snapshot captures rather than scheduling a second timer in the resource.
function useCaptureTick() {
  const [capturedAt, setCapturedAt] = React.useState(Date.now);
  React.useEffect(() => {
    const timer = setInterval(() => setCapturedAt(Date.now()), 5000);
    return () => clearInterval(timer);
  }, []);
  return capturedAt;
}

function resolveAfter<T>(ms: number, value: T): Promise<T> {
  return new Promise((resolve) => setTimeout(() => resolve(value), ms));
}

describe('useResource periodic refresh', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(1000);
  });

  afterEach(() => vi.useRealTimers());

  const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

  it('commits six-second responses across five-second captures without overlapping loads', async () => {
    let active = 0;
    let peak = 0;
    const load = vi.fn(async () => {
      active += 1;
      peak = Math.max(peak, active);
      try {
        return await resolveAfter(6000, Date.now());
      } finally {
        active -= 1;
      }
    });
    const fast = vi.fn(() => Promise.resolve(Date.now()));
    const { result } = renderHook(() => {
      const pollKey = useCaptureTick();
      return {
        slow: useResource(load, [], { pollKey }),
        fast: useResource(fast, [], { pollKey }),
      };
    });
    expect(load).toHaveBeenCalledTimes(1);
    await advance(5000);
    expect(load).toHaveBeenCalledTimes(1);
    expect(fast).toHaveBeenCalledTimes(2);
    expect(result.current.slow.refreshing).toBe(true);
    await advance(1000);
    expect(result.current.slow).toMatchObject({ status: 'ready', data: 1000, refreshing: false });

    await advance(4000);
    expect(load).toHaveBeenCalledTimes(2);
    expect(result.current.slow).toMatchObject({ status: 'ready', data: 1000, refreshing: true });
    await advance(5000);
    expect(load).toHaveBeenCalledTimes(2);
    await advance(1000);
    expect(result.current.slow).toMatchObject({ status: 'ready', data: 11000, refreshing: false });
    expect(peak).toBe(1);
  });

  it('lets explicit reload supersede a slow poll and ignores its late settlement', async () => {
    const load = vi
      .fn<(options: { signal: AbortSignal }) => Promise<string>>()
      .mockImplementationOnce(() => resolveAfter(6000, 'retired'))
      .mockImplementationOnce(() => resolveAfter(2000, 'manual'));
    const { result } = renderHook(() => useResource(load, [], { pollKey: useCaptureTick() }));
    await advance(5000);
    expect(load).toHaveBeenCalledTimes(1);
    const firstSignal = load.mock.calls[0][0].signal;
    expect(firstSignal.aborted).toBe(false);

    let manual!: Promise<void>;
    act(() => {
      manual = result.current.reload();
    });
    expect(firstSignal.aborted).toBe(true);
    expect(load).toHaveBeenCalledTimes(2);
    expect(load.mock.calls[1][0].signal.aborted).toBe(false);
    await advance(1000); // The retired mock ignores cancellation and settles anyway.
    expect(result.current).toMatchObject({ status: 'loading', refreshing: true });
    await advance(1000);
    await manual;
    expect(result.current).toMatchObject({ status: 'ready', data: 'manual', refreshing: false });
  });

  it('preserves stale data on a poll timeout and resumes polling after failure', async () => {
    const timeout = new RequestTimeoutError(12000);
    const load = vi
      .fn<() => Promise<number>>()
      .mockResolvedValueOnce(1)
      .mockImplementationOnce(
        () => new Promise((_, reject) => setTimeout(() => reject(timeout), 12000)),
      )
      .mockImplementationOnce(() => resolveAfter(1000, 2));
    const { result } = renderHook(() => useResource(load, [], { pollKey: useCaptureTick() }));
    await advance(0);
    const firstUpdatedAt = result.current.updatedAt;
    expect(result.current.data).toBe(1);
    await advance(5000);
    await advance(5000);
    await advance(5000);
    expect(load).toHaveBeenCalledTimes(2);
    await advance(2000);
    expect(result.current).toMatchObject({
      status: 'error',
      data: 1,
      error: timeout,
      updatedAt: firstUpdatedAt,
      refreshing: false,
    });
    await advance(3000);
    expect(load).toHaveBeenCalledTimes(3);
    expect(result.current).toMatchObject({
      status: 'error',
      data: 1,
      error: timeout,
      updatedAt: firstUpdatedAt,
      refreshing: true,
    });
    await advance(1000);
    expect(result.current).toMatchObject({
      status: 'ready',
      data: 2,
      error: null,
      updatedAt: 22000,
      refreshing: false,
    });
  });

  it('preserves stale data on an unsolicited poll AbortError and recovers on the next tick', async () => {
    const pending = deferred<number>();
    const error = Object.assign(new Error('Response body aborted'), { name: 'AbortError' });
    const load = vi
      .fn<(options: { signal: AbortSignal }) => Promise<number>>()
      .mockResolvedValueOnce(1)
      .mockReturnValueOnce(pending.promise)
      .mockResolvedValueOnce(2);
    const { result } = renderHook(() => useResource(load, [], { pollKey: useCaptureTick() }));
    await advance(0);
    const firstUpdatedAt = result.current.updatedAt;
    expect(result.current).toMatchObject({ status: 'ready', data: 1, refreshing: false });
    expect(firstUpdatedAt).toBe(1000);

    await advance(5000);
    expect(load).toHaveBeenCalledTimes(2);
    expect(result.current.refreshing).toBe(true);
    expect(load.mock.calls[1][0].signal.aborted).toBe(false);
    await act(async () => {
      pending.reject(error);
      await expect(pending.promise).rejects.toBe(error);
    });

    expect(result.current).toMatchObject({
      status: 'error',
      data: 1,
      updatedAt: firstUpdatedAt,
      refreshing: false,
    });
    expect(result.current.error).toBe(error);

    await advance(5000);
    expect(load).toHaveBeenCalledTimes(3);
    expect(result.current).toMatchObject({
      status: 'ready',
      data: 2,
      error: null,
      updatedAt: 11000,
      refreshing: false,
    });
  });

  it('supersedes on dependency and identity changes even when a poll tick coincides', async () => {
    const load = vi.fn((key: string, revision: number, _options: { signal: AbortSignal }) =>
      resolveAfter(6000, `${key}-${revision}`),
    );
    const { result, rerender } = renderHook(
      ({ key, revision, pollKey }) =>
        useResource((options) => load(key, revision, options), [revision], { key, pollKey }),
      { initialProps: { key: 'A', revision: 0, pollKey: 1000 } },
    );
    const oldScope = result.current.scope;
    await advance(5000);
    rerender({ key: 'A', revision: 1, pollKey: 6000 });
    expect(load).toHaveBeenCalledTimes(2);
    expect(load.mock.calls[0][2].signal.aborted).toBe(true);
    rerender({ key: 'B', revision: 1, pollKey: 6000 });
    expect(load).toHaveBeenCalledTimes(3);
    expect(load.mock.calls[1][2].signal.aborted).toBe(true);
    expect(oldScope.isCurrent()).toBe(false);
    await advance(6000);
    expect(result.current).toMatchObject({ status: 'ready', data: 'B-1', refreshing: false });
    expect(load).toHaveBeenCalledTimes(3);
  });

  it('cancels the active poll on unmount and ignores retained callbacks and late results', async () => {
    const load = vi.fn((_options: { signal: AbortSignal }) => resolveAfter(6000, 'late'));
    const reconcile = vi.fn((_prev: string | undefined, value: string) => value);
    const { result, unmount } = renderHook(() =>
      useResource(load, [], { pollKey: useCaptureTick(), reconcile }),
    );
    await advance(5000);
    expect(load).toHaveBeenCalledTimes(1);
    const before = result.current;
    const signal = load.mock.calls[0][0].signal;
    unmount();
    expect(signal.aborted).toBe(true);
    expect(before.scope.isCurrent()).toBe(false);
    await before.reload();
    await before.scope.invalidate();
    await advance(10000);
    expect(load).toHaveBeenCalledTimes(1);
    expect(reconcile).not.toHaveBeenCalled();
    expect(result.current).toBe(before);
  });
});
