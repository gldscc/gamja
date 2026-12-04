import * as React from 'react';
import { act, renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { useLatestRequest } from '@/hooks/useLatestRequest';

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

describe('useLatestRequest', () => {
  it('returns a referentially stable guard object across re-renders', () => {
    const { result, rerender } = renderHook(() => useLatestRequest());
    const first = result.current;
    rerender();
    expect(result.current).toBe(first);
    expect(result.current.begin).toBe(first.begin);
    expect(result.current.isCurrent).toBe(first.isCurrent);
    expect(result.current.invalidate).toBe(first.invalidate);
    expect(result.current.run).toBe(first.run);
  });

  it('discards out-of-order slow request #1 when fast request #2 resolves first', async () => {
    const { result } = renderHook(() => useLatestRequest());

    const slow = createDeferred<string>();
    const fast = createDeferred<string>();

    const onSuccess1 = vi.fn();
    const onError1 = vi.fn();
    const onFinally1 = vi.fn();

    const onSuccess2 = vi.fn();
    const onError2 = vi.fn();
    const onFinally2 = vi.fn();

    const p1 = result.current.run(() => slow.promise, onSuccess1, onError1, onFinally1);
    const p2 = result.current.run(() => fast.promise, onSuccess2, onError2, onFinally2);

    await act(async () => {
      fast.resolve('second-response');
      await p2;
    });

    expect(onSuccess2).toHaveBeenCalledTimes(1);
    expect(onSuccess2).toHaveBeenCalledWith('second-response');
    expect(onError2).not.toHaveBeenCalled();
    expect(onFinally2).toHaveBeenCalledTimes(1);

    await act(async () => {
      slow.resolve('stale-first-response');
      await p1;
    });

    expect(onSuccess1).not.toHaveBeenCalled();
    expect(onError1).not.toHaveBeenCalled();
    expect(onFinally1).not.toHaveBeenCalled();
  });

  it('discards out-of-order slow rejection after a newer request starts', async () => {
    const { result } = renderHook(() => useLatestRequest());

    const slowFail = createDeferred<string>();
    const newer = createDeferred<string>();

    const onSuccess1 = vi.fn();
    const onError1 = vi.fn();
    const onFinally1 = vi.fn();

    const onSuccess2 = vi.fn();
    const onError2 = vi.fn();
    const onFinally2 = vi.fn();

    const p1 = result.current.run(() => slowFail.promise, onSuccess1, onError1, onFinally1);
    const p2 = result.current.run(() => newer.promise, onSuccess2, onError2, onFinally2);

    await act(async () => {
      slowFail.reject(new Error('stale boom'));
      await p1;
    });

    expect(onSuccess1).not.toHaveBeenCalled();
    expect(onError1).not.toHaveBeenCalled();
    expect(onFinally1).not.toHaveBeenCalled();

    await act(async () => {
      newer.resolve('fresh');
      await p2;
    });

    expect(onSuccess2).toHaveBeenCalledWith('fresh');
    expect(onFinally2).toHaveBeenCalledTimes(1);
  });

  it('discards in-flight resolution and rejection after invalidate()', async () => {
    const { result } = renderHook(() => useLatestRequest());

    const pendingResolve = createDeferred<number>();
    const onSuccess = vi.fn();
    const onError = vi.fn();
    const onFinally = vi.fn();

    const token = result.current.begin();
    expect(result.current.isCurrent(token)).toBe(true);
    result.current.invalidate();
    expect(result.current.isCurrent(token)).toBe(false);

    const p = result.current.run(() => pendingResolve.promise, onSuccess, onError, onFinally);
    result.current.invalidate();

    await act(async () => {
      pendingResolve.resolve(42);
      await p;
    });

    expect(onSuccess).not.toHaveBeenCalled();
    expect(onError).not.toHaveBeenCalled();
    expect(onFinally).not.toHaveBeenCalled();

    const pendingReject = createDeferred<number>();
    const pErr = result.current.run(() => pendingReject.promise, onSuccess, onError, onFinally);
    result.current.invalidate();

    await act(async () => {
      pendingReject.reject(new Error('discarded'));
      await pErr;
    });

    expect(onSuccess).not.toHaveBeenCalled();
    expect(onError).not.toHaveBeenCalled();
    expect(onFinally).not.toHaveBeenCalled();
  });

  it('ignores post-unmount resolution and rejection', async () => {
    const { result, unmount } = renderHook(() => useLatestRequest());

    const pending = createDeferred<string>();
    const onSuccess = vi.fn();
    const onError = vi.fn();
    const onFinally = vi.fn();

    const token = result.current.begin();
    expect(result.current.isCurrent(token)).toBe(true);

    const p = result.current.run(() => pending.promise, onSuccess, onError, onFinally);
    unmount();

    expect(result.current.isCurrent(token)).toBe(false);

    await act(async () => {
      pending.resolve('after-unmount');
      await p;
    });

    expect(onSuccess).not.toHaveBeenCalled();
    expect(onError).not.toHaveBeenCalled();
    expect(onFinally).not.toHaveBeenCalled();
  });

  it('handles React StrictMode double-mount cleanly', async () => {
    const wrapper = ({ children }: { children: React.ReactNode }) =>
      React.createElement(React.StrictMode, null, children);

    const { result } = renderHook(() => useLatestRequest(), { wrapper });
    const onSuccess = vi.fn();
    const onFinally = vi.fn();

    await act(async () => {
      await result.current.run(
        async () => 'strict-mode-ok',
        onSuccess,
        undefined,
        onFinally,
      );
    });

    expect(onSuccess).toHaveBeenCalledWith('strict-mode-ok');
    expect(onFinally).toHaveBeenCalledTimes(1);
  });
});
