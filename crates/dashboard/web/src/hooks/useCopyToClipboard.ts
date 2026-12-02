import * as React from 'react';

const DEFAULT_RESET_AFTER_MS = 1500;

export interface UseCopyToClipboardOptions {
  resetAfterMs?: number;
  onSuccess?: (text: string, key?: string) => void;
  onError?: (error: unknown, key?: string) => void;
}

export interface CopyToClipboardCallOptions {
  key?: string;
  onSuccess?: () => void;
  onError?: (error: unknown) => void;
}

export interface CopyToClipboardState {
  copied: boolean;
  copiedKey: string | null;
  copy: (text: string, options?: CopyToClipboardCallOptions) => Promise<boolean>;
  reset: () => void;
}

interface CopiedState {
  key: string | null;
}

/**
 * Shared clipboard write hook with transient copied state, timer cleanup on
 * unmount/re-copy, and resilience against missing or failing Clipboard APIs.
 */
export function useCopyToClipboard(options?: UseCopyToClipboardOptions): CopyToClipboardState {
  const resetAfterMs = options?.resetAfterMs ?? DEFAULT_RESET_AFTER_MS;
  const [state, setState] = React.useState<CopiedState | null>(null);

  const mountedRef = React.useRef(true);
  const seqRef = React.useRef(0);
  const timerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const optionsRef = React.useRef(options);
  optionsRef.current = options;

  const clearTimer = React.useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      seqRef.current += 1;
      clearTimer();
    };
  }, [clearTimer]);

  const reset = React.useCallback(() => {
    seqRef.current += 1;
    clearTimer();
    if (mountedRef.current) {
      setState(null);
    }
  }, [clearTimer]);

  const copy = React.useCallback(
    async (text: string, callOptions?: CopyToClipboardCallOptions): Promise<boolean> => {
      const seq = ++seqRef.current;
      clearTimer();
      try {
        const writeText =
          typeof navigator !== 'undefined' ? navigator.clipboard?.writeText : undefined;
        if (typeof writeText !== 'function') {
          throw new Error('Clipboard API unavailable');
        }
        await writeText.call(navigator.clipboard, text);
        if (!mountedRef.current || seq !== seqRef.current) {
          return false;
        }
        const key = callOptions?.key ?? null;
        setState({ key });
        if (resetAfterMs > 0) {
          timerRef.current = setTimeout(() => {
            timerRef.current = null;
            if (mountedRef.current && seq === seqRef.current) {
              setState(null);
            }
          }, resetAfterMs);
        }
        callOptions?.onSuccess?.();
        optionsRef.current?.onSuccess?.(text, callOptions?.key);
        return true;
      } catch (err) {
        if (!mountedRef.current || seq !== seqRef.current) {
          return false;
        }
        setState(null);
        callOptions?.onError?.(err);
        optionsRef.current?.onError?.(err, callOptions?.key);
        return false;
      }
    },
    [clearTimer, resetAfterMs],
  );

  return React.useMemo(
    () => ({
      copied: state !== null,
      copiedKey: state?.key ?? null,
      copy,
      reset,
    }),
    [state, copy, reset],
  );
}
