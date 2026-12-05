import * as React from 'react';
import { toError } from '@/lib/api';
import { useLatestRequest } from './useLatestRequest';

export type ResourceStatus = 'loading' | 'ready' | 'error';

export interface Resource<T> {
  /** `loading` until the first settle; `error` keeps the last good `data` (stale). */
  status: ResourceStatus;
  data: T | undefined;
  error: Error | null;
  /** Epoch ms of the last successful load. */
  updatedAt: number | null;
  /** True while any load (first or refresh) is in flight. */
  refreshing: boolean;
  reload: () => Promise<void>;
  /** Local optimistic/streamed update of the loaded data. */
  mutate: (update: (prev: T | undefined) => T) => void;
}

type ResourceSnapshot<T> = Omit<Resource<T>, 'reload' | 'mutate'>;

const INITIAL: ResourceSnapshot<never> = {
  status: 'loading',
  data: undefined,
  error: null,
  updatedAt: null,
  refreshing: true,
};

/**
 * Latest-wins async resource that never hides failures: a failed load surfaces as
 * `status: 'error'` while preserving the previous data so views can render it as stale.
 * Built on `useLatestRequest` (the canonical stale-response guard); reloads whenever
 * `deps` change.
 */
export function useResource<T>(load: () => Promise<T>, deps: React.DependencyList): Resource<T> {
  const req = useLatestRequest();
  const loadRef = React.useRef(load);
  loadRef.current = load;
  const [snap, setSnap] = React.useState<ResourceSnapshot<T>>(INITIAL);

  const reload = React.useCallback(async () => {
    setSnap((prev) => (prev.refreshing ? prev : { ...prev, refreshing: true }));
    await req.run(
      () => loadRef.current(),
      (value) =>
        setSnap({ status: 'ready', data: value, error: null, updatedAt: Date.now(), refreshing: false }),
      (err) =>
        setSnap((prev) => ({
          status: 'error',
          data: prev.data,
          error: toError(err),
          updatedAt: prev.updatedAt,
          refreshing: false,
        })),
    );
  }, [req]);

  const mutate = React.useCallback((update: (prev: T | undefined) => T) => {
    setSnap((prev) => ({ ...prev, data: update(prev.data) }));
  }, []);

  React.useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- caller-provided deps drive reloads
  }, [reload, ...deps]);

  return React.useMemo(() => ({ ...snap, reload, mutate }), [snap, reload, mutate]);
}
