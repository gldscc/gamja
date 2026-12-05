import { act, renderHook, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/lib/api';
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
    const { result } = renderHook(() =>
      useResource(() => Promise.reject(new ApiError(503)), []),
    );

    await waitFor(() => expect(result.current.status).toBe('error'));
    expect(result.current.error).toBeInstanceOf(ApiError);
    expect(result.current.data).toBeUndefined();
    expect(result.current.updatedAt).toBeNull();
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
