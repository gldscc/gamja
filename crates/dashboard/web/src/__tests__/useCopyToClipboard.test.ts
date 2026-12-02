import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';

describe('hooks/useCopyToClipboard', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('copies text, exposes transient copied/copiedKey state, and resets after timeout', async () => {
    const onHookSuccess = vi.fn();
    const onCallSuccess = vi.fn();
    const { result } = renderHook(() =>
      useCopyToClipboard({ resetAfterMs: 1200, onSuccess: onHookSuccess }),
    );

    expect(result.current.copied).toBe(false);
    expect(result.current.copiedKey).toBeNull();

    await act(async () => {
      const ok = await result.current.copy('secret-token', {
        key: 'scim-tok',
        onSuccess: onCallSuccess,
      });
      expect(ok).toBe(true);
    });

    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('secret-token');
    expect(result.current.copied).toBe(true);
    expect(result.current.copiedKey).toBe('scim-tok');
    expect(onCallSuccess).toHaveBeenCalledTimes(1);
    expect(onHookSuccess).toHaveBeenCalledWith('secret-token', 'scim-tok');

    act(() => {
      vi.advanceTimersByTime(1199);
    });
    expect(result.current.copied).toBe(true);

    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(result.current.copied).toBe(false);
    expect(result.current.copiedKey).toBeNull();
  });

  it('resets timer when copy is invoked again before timeout expires', async () => {
    const { result } = renderHook(() => useCopyToClipboard({ resetAfterMs: 1000 }));

    await act(async () => {
      await result.current.copy('first', { key: 'k1' });
    });
    act(() => {
      vi.advanceTimersByTime(600);
    });

    await act(async () => {
      await result.current.copy('second', { key: 'k2' });
    });
    expect(result.current.copiedKey).toBe('k2');

    act(() => {
      vi.advanceTimersByTime(600);
    });
    expect(result.current.copied).toBe(true);
    expect(result.current.copiedKey).toBe('k2');

    act(() => {
      vi.advanceTimersByTime(400);
    });
    expect(result.current.copied).toBe(false);
    expect(result.current.copiedKey).toBeNull();
  });

  it('clears pending reset timer on unmount without post-unmount state updates', async () => {
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const { result, unmount } = renderHook(() => useCopyToClipboard({ resetAfterMs: 1500 }));

    await act(async () => {
      await result.current.copy('value');
    });
    expect(result.current.copied).toBe(true);

    unmount();
    expect(clearTimeoutSpy).toHaveBeenCalled();

    act(() => {
      vi.runAllTimers();
    });
    expect(errorSpy).not.toHaveBeenCalled();
  });

  it('handles clipboard rejection and missing clipboard API gracefully', async () => {
    const onHookError = vi.fn();
    const onCallError = vi.fn();
    vi.spyOn(navigator.clipboard, 'writeText').mockRejectedValueOnce(new Error('denied'));

    const { result } = renderHook(() => useCopyToClipboard({ onError: onHookError }));

    await act(async () => {
      const ok = await result.current.copy('fail', { key: 'k', onError: onCallError });
      expect(ok).toBe(false);
    });

    expect(result.current.copied).toBe(false);
    expect(result.current.copiedKey).toBeNull();
    expect(onCallError).toHaveBeenCalledTimes(1);
    expect(onHookError).toHaveBeenCalledTimes(1);

    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: undefined,
    });

    await act(async () => {
      const ok = await result.current.copy('missing-api');
      expect(ok).toBe(false);
    });
    expect(result.current.copied).toBe(false);
  });

  it('supports manual reset()', async () => {
    const { result } = renderHook(() => useCopyToClipboard({ resetAfterMs: 5000 }));

    await act(async () => {
      await result.current.copy('abc');
    });
    expect(result.current.copied).toBe(true);

    act(() => {
      result.current.reset();
    });
    expect(result.current.copied).toBe(false);
    expect(result.current.copiedKey).toBeNull();
  });
});
