import * as React from 'react';

export interface LatestRequestGuard {
  begin: () => number;
  isCurrent: (token: number) => boolean;
  invalidate: () => void;
  run: <T>(
    fn: () => Promise<T>,
    onSuccess: (value: T) => void,
    onError?: (err: unknown) => void,
    onFinally?: () => void,
  ) => Promise<void>;
}

/**
 * Monotonic sequence-counter guard for latest-wins async loaders.
 *
 * Prevents stale out-of-order responses and post-unmount settlements from
 * overwriting newer UI state. Instantiate one guard per independent resource
 * stream so concurrent streams do not cancel each other.
 */
export function useLatestRequest(): LatestRequestGuard {
  const seqRef = React.useRef(0);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      seqRef.current += 1;
    };
  }, []);

  return React.useMemo<LatestRequestGuard>(() => {
    const begin = () => {
      seqRef.current += 1;
      return seqRef.current;
    };

    const isCurrent = (token: number) => mountedRef.current && seqRef.current === token;

    const invalidate = () => {
      seqRef.current += 1;
    };

    const run = async <T,>(
      fn: () => Promise<T>,
      onSuccess: (value: T) => void,
      onError?: (err: unknown) => void,
      onFinally?: () => void,
    ): Promise<void> => {
      const token = begin();
      let outcome: { ok: true; value: T } | { ok: false; error: unknown };
      try {
        outcome = { ok: true, value: await fn() };
      } catch (error) {
        outcome = { ok: false, error };
      }

      if (!isCurrent(token)) {
        return;
      }

      try {
        if (outcome.ok) {
          onSuccess(outcome.value);
        } else {
          onError?.(outcome.error);
        }
      } finally {
        if (isCurrent(token)) {
          onFinally?.();
        }
      }
    };

    return { begin, isCurrent, invalidate, run };
  }, []);
}
