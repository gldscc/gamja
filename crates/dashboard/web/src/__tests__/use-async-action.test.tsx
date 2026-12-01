import { act, renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { useAsyncAction } from '@/hooks/useAsyncAction';

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('hooks/useAsyncAction', () => {
  it('starts in idle state by default and supports initialError', () => {
    const idleHook = renderHook(() => useAsyncAction());
    expect(idleHook.result.current.status).toBe('idle');
    expect(idleHook.result.current.loading).toBe(false);
    expect(idleHook.result.current.error).toBeNull();

    const errHook = renderHook(() => useAsyncAction({ initialError: 'Session expired.' }));
    expect(errHook.result.current.status).toBe('error');
    expect(errHook.result.current.loading).toBe(false);
    expect(errHook.result.current.error).toBe('Session expired.');
  });

  it('transitions idle -> running -> idle on success and invokes onSuccess', async () => {
    const deferred = createDeferred<string>();
    const onSuccess = vi.fn();
    const { result } = renderHook(() => useAsyncAction());

    let runPromise!: ReturnType<typeof result.current.run<string>>;
    act(() => {
      runPromise = result.current.run(() => deferred.promise, { onSuccess });
    });

    expect(result.current.status).toBe('running');
    expect(result.current.loading).toBe(true);
    expect(result.current.error).toBeNull();

    await act(async () => {
      deferred.resolve('ok-value');
      const outcome = await runPromise;
      expect(outcome).toEqual({ ok: true, value: 'ok-value' });
    });

    expect(result.current.status).toBe('idle');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();
    expect(onSuccess).toHaveBeenCalledWith('ok-value');
  });

  it('transitions idle -> running -> error, supports mapError override, and clears error on retry', async () => {
    const onError = vi.fn();
    const { result } = renderHook(() =>
      useAsyncAction({
        mapError: (err) => `Hook mapped: ${String(err)}`,
      }),
    );

    await act(async () => {
      const outcome = await result.current.run(() => Promise.reject('boom'), { onError });
      expect(outcome).toEqual({ ok: false, error: 'Hook mapped: boom', aborted: false });
    });

    expect(result.current.status).toBe('error');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBe('Hook mapped: boom');
    expect(onError).toHaveBeenCalledWith('boom', 'Hook mapped: boom');

    // Per-call mapError overrides hook-level mapError
    await act(async () => {
      const outcome = await result.current.run(() => Promise.reject(new Error('raw')), {
        mapError: () => 'Call override error',
      });
      expect(outcome).toEqual({ ok: false, error: 'Call override error', aborted: false });
    });
    expect(result.current.error).toBe('Call override error');

    // Subsequent successful run clears prior error immediately while running and ends idle
    const nextDeferred = createDeferred<number>();
    let retryPromise!: ReturnType<typeof result.current.run<number>>;
    act(() => {
      retryPromise = result.current.run(() => nextDeferred.promise);
    });
    expect(result.current.status).toBe('running');
    expect(result.current.error).toBeNull();

    await act(async () => {
      nextDeferred.resolve(7);
      expect(await retryPromise).toEqual({ ok: true, value: 7 });
    });
    expect(result.current.status).toBe('idle');
    expect(result.current.error).toBeNull();
  });

  it('uses Error.message and default fallback when no mapError is supplied', async () => {
    const { result } = renderHook(() => useAsyncAction());

    await act(async () => {
      await result.current.run(() => Promise.reject(new Error('Network down')));
    });
    expect(result.current.error).toBe('Network down');

    await act(async () => {
      await result.current.run(() => Promise.reject('non-error-value'));
    });
    expect(result.current.error).toBe('Action failed.');
  });

  it('aborts and ignores stale overlapping calls so older resolutions/rejections cannot overwrite newer state', async () => {
    const first = createDeferred<string>();
    const second = createDeferred<string>();
    const signals: AbortSignal[] = [];
    const onFirstSuccess = vi.fn();
    const onSecondSuccess = vi.fn();
    const { result } = renderHook(() => useAsyncAction());

    let p1!: ReturnType<typeof result.current.run<string>>;
    let p2!: ReturnType<typeof result.current.run<string>>;

    act(() => {
      p1 = result.current.run(
        (signal) => {
          signals.push(signal);
          return first.promise;
        },
        { onSuccess: onFirstSuccess },
      );
    });
    expect(signals[0]?.aborted).toBe(false);

    act(() => {
      p2 = result.current.run(
        (signal) => {
          signals.push(signal);
          return second.promise;
        },
        { onSuccess: onSecondSuccess },
      );
    });

    // First call was aborted when second call started
    expect(signals[0]?.aborted).toBe(true);
    expect(signals[1]?.aborted).toBe(false);
    expect(result.current.status).toBe('running');

    // Stale first call resolves late: must NOT flip status to idle or call onSuccess
    await act(async () => {
      first.resolve('stale');
      expect(await p1).toEqual({ ok: false, error: null, aborted: true });
    });
    expect(result.current.status).toBe('running');
    expect(result.current.loading).toBe(true);
    expect(onFirstSuccess).not.toHaveBeenCalled();

    // Newer second call resolves cleanly
    await act(async () => {
      second.resolve('fresh');
      expect(await p2).toEqual({ ok: true, value: 'fresh' });
    });
    expect(result.current.status).toBe('idle');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();
    expect(onSecondSuccess).toHaveBeenCalledWith('fresh');
  });

  it('ignores stale overlapping call rejections without overwriting newer idle state', async () => {
    const first = createDeferred<string>();
    const second = createDeferred<string>();
    const onFirstError = vi.fn();
    const { result } = renderHook(() => useAsyncAction());

    let p1!: ReturnType<typeof result.current.run<string>>;
    let p2!: ReturnType<typeof result.current.run<string>>;

    act(() => {
      p1 = result.current.run(() => first.promise, { onError: onFirstError });
      p2 = result.current.run(() => second.promise);
    });

    await act(async () => {
      second.resolve('ok');
      await p2;
    });
    expect(result.current.status).toBe('idle');

    await act(async () => {
      first.reject(new Error('stale failure'));
      expect(await p1).toEqual({ ok: false, error: null, aborted: true });
    });

    expect(result.current.status).toBe('idle');
    expect(result.current.error).toBeNull();
    expect(onFirstError).not.toHaveBeenCalled();
  });

  it('reset() cancels in-flight call and clears error state', async () => {
    const deferred = createDeferred<string>();
    let capturedSignal!: AbortSignal;
    const { result } = renderHook(() => useAsyncAction());

    let runPromise!: ReturnType<typeof result.current.run<string>>;
    act(() => {
      runPromise = result.current.run((signal) => {
        capturedSignal = signal;
        return deferred.promise;
      });
    });

    act(() => {
      result.current.reset();
    });

    expect(capturedSignal.aborted).toBe(true);
    expect(result.current.status).toBe('idle');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();

    await act(async () => {
      deferred.reject(new Error('late error'));
      expect(await runPromise).toEqual({ ok: false, error: null, aborted: true });
    });
    expect(result.current.status).toBe('idle');
    expect(result.current.error).toBeNull();
  });

  it('aborts in-flight call on unmount and skips post-unmount state updates/callbacks', async () => {
    const deferred = createDeferred<string>();
    let capturedSignal!: AbortSignal;
    const onSuccess = vi.fn();
    const { result, unmount } = renderHook(() => useAsyncAction());

    let runPromise!: ReturnType<typeof result.current.run<string>>;
    act(() => {
      runPromise = result.current.run(
        (signal) => {
          capturedSignal = signal;
          return deferred.promise;
        },
        { onSuccess },
      );
    });

    unmount();
    expect(capturedSignal.aborted).toBe(true);

    deferred.resolve('after-unmount');
    const outcome = await runPromise;
    expect(outcome).toEqual({ ok: false, error: null, aborted: true });
    expect(onSuccess).not.toHaveBeenCalled();
  });

  it('treats an AbortError thrown by the current task as aborted rather than error state', async () => {
    const { result } = renderHook(() => useAsyncAction());

    await act(async () => {
      const outcome = await result.current.run(() =>
        Promise.reject(new DOMException('The operation was aborted', 'AbortError')),
      );
      expect(outcome).toEqual({ ok: false, error: null, aborted: true });
    });

    expect(result.current.status).toBe('idle');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();
  });

  it('setError sets error state, invalidates in-flight calls, and clears on null', async () => {
    const deferred = createDeferred<string>();
    const { result } = renderHook(() => useAsyncAction());

    let runPromise!: ReturnType<typeof result.current.run<string>>;
    act(() => {
      runPromise = result.current.run(() => deferred.promise);
    });

    act(() => {
      result.current.setError('External error');
    });
    expect(result.current.status).toBe('error');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBe('External error');

    await act(async () => {
      deferred.resolve('late');
      expect(await runPromise).toEqual({ ok: false, error: null, aborted: true });
    });
    expect(result.current.error).toBe('External error');

    act(() => {
      result.current.setError(null);
    });
    expect(result.current.status).toBe('idle');
    expect(result.current.error).toBeNull();
  });

  it('uses latest mapError after rerender while preserving stable callback identities', async () => {
    let prefix = 'v1';
    const { result, rerender } = renderHook(
      ({ label }) =>
        useAsyncAction({
          mapError: (err) => `${label}: ${err instanceof Error ? err.message : String(err)}`,
        }),
      { initialProps: { label: prefix } },
    );

    const initialRun = result.current.run;
    const initialReset = result.current.reset;
    const initialSetError = result.current.setError;

    prefix = 'v2';
    rerender({ label: prefix });

    expect(result.current.run).toBe(initialRun);
    expect(result.current.reset).toBe(initialReset);
    expect(result.current.setError).toBe(initialSetError);

    await act(async () => {
      const outcome = await result.current.run(() => Promise.reject(new Error('timeout')));
      expect(outcome).toEqual({ ok: false, error: 'v2: timeout', aborted: false });
    });
    expect(result.current.error).toBe('v2: timeout');
  });

  it('falls back to default message for whitespace-only Error.message and synchronous throws', async () => {
    const { result } = renderHook(() => useAsyncAction());

    await act(async () => {
      const outcome = await result.current.run(() => Promise.reject(new Error('   ')));
      expect(outcome).toEqual({ ok: false, error: 'Action failed.', aborted: false });
    });
    expect(result.current.error).toBe('Action failed.');

    await act(async () => {
      const outcome = await result.current.run(() => {
        throw new Error('sync boom');
      });
      expect(outcome).toEqual({ ok: false, error: 'sync boom', aborted: false });
    });
    expect(result.current.error).toBe('sync boom');
  });

  it('treats plain objects with name AbortError as aborted and clears error on empty setError', async () => {
    const onError = vi.fn();
    const { result } = renderHook(() => useAsyncAction());

    await act(async () => {
      const outcome = await result.current.run(
        () => Promise.reject({ name: 'AbortError', message: 'cancelled' }),
        { onError },
      );
      expect(outcome).toEqual({ ok: false, error: null, aborted: true });
    });
    expect(result.current.status).toBe('idle');
    expect(result.current.error).toBeNull();
    expect(onError).not.toHaveBeenCalled();

    act(() => {
      result.current.setError('Transient warning');
    });
    expect(result.current.status).toBe('error');

    act(() => {
      result.current.setError('');
    });
    expect(result.current.status).toBe('idle');
    expect(result.current.error).toBeNull();
  });
});
