import * as React from 'react';
import { toError } from '@/lib/api';
import { useLatestRequest } from './useLatestRequest';

export type ResourceStatus = 'loading' | 'ready' | 'error';

export interface ResourceScope {
  /** True only while this exact scope generation is committed and mounted. */
  isCurrent: () => boolean;
  /**
   * A successful server mutation can invalidate its affected identity even after
   * A -> B -> A. Reload the active generation, never the retired callback's load.
   * Without a matcher, invalidate the identity captured by this scope.
   */
  invalidate: (affectsKey?: (key: string | undefined) => boolean) => Promise<void>;
}

export interface Resource<T> {
  scope: ResourceScope;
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

export interface UseResourceOptions<T> {
  /** Identity of the loaded resource, separate from same-resource refresh deps. */
  key?: string;
  /**
   * Reconciles a freshly loaded snapshot with the current resource data when a
   * load succeeds (for example, to preserve streamed updates that arrived while
   * the reload was in flight). When omitted, the loaded snapshot replaces `prev`.
   */
  reconcile?: (prev: T | undefined, loaded: T) => T;
}

type ResourceSnapshot<T> = Omit<Resource<T>, 'scope' | 'reload' | 'mutate'>;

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
 * `deps` change. Changing the optional resource key resets the snapshot rather
 * than carrying data and errors into a different identity.
 */
export function useResource<T>(
  load: () => Promise<T>,
  deps: React.DependencyList,
  options?: UseResourceOptions<T>,
): Resource<T> {
  const req = useLatestRequest();
  // A key change starts a fresh resource before React commits the new scope.
  // Give each identity transition its own token, including A -> B -> A.
  const key = options?.key;
  const [state, setState] = React.useState(() => ({
    scope: { key },
    snap: INITIAL as ResourceSnapshot<T>,
  }));
  const scope = state.scope.key === key ? state.scope : { key };
  const snap = state.scope === scope ? state.snap : INITIAL;
  if (state.scope !== scope) setState({ scope, snap });
  const committed = React.useRef<{
    scope: typeof scope;
    load: typeof load;
    reconcile: UseResourceOptions<T>['reconcile'];
    reload: Resource<T>['reload'];
  } | null>(null);

  const resourceScope = React.useMemo<ResourceScope>(
    () => ({
      isCurrent: () => committed.current?.scope === scope,
      invalidate: async (affectsKey = (key) => key === scope.key) => {
        const active = committed.current;
        if (active && affectsKey(active.scope.key)) await active.reload();
      },
    }),
    [scope],
  );

  const setSnap = React.useCallback(
    (update: (prev: ResourceSnapshot<T>) => ResourceSnapshot<T>) => {
      if (!resourceScope.isCurrent()) return;
      setState((prev) => {
        if (prev.scope !== scope) return prev;
        const next = update(prev.snap);
        return next === prev.snap ? prev : { scope, snap: next };
      });
    },
    [scope, resourceScope],
  );

  const reload = React.useCallback(async () => {
    const active = committed.current;
    if (active?.scope !== scope) return;
    setSnap((prev) => (prev.refreshing ? prev : { ...prev, refreshing: true }));
    await req.run(
      active.load,
      (value) => {
        const reconcile = committed.current?.reconcile;
        setSnap((prev) => ({
          status: 'ready',
          data: reconcile ? reconcile(prev.data, value) : value,
          error: null,
          updatedAt: Date.now(),
          refreshing: false,
        }));
      },
      (err) =>
        setSnap((prev) => ({
          status: 'error',
          data: prev.data,
          error: toError(err),
          updatedAt: prev.updatedAt,
          refreshing: false,
        })),
    );
  }, [req, scope, setSnap]);

  const mutate = React.useCallback(
    (update: (prev: T | undefined) => T) => {
      setSnap((prev) => {
        const next = update(prev.data);
        return Object.is(next, prev.data) ? prev : { ...prev, data: next };
      });
    },
    [setSnap],
  );

  // Only committed renders may redirect mutation invalidation or provide a
  // loader/reconciler. An abandoned render must not retire the active scope.
  React.useLayoutEffect(() => {
    committed.current = { scope, load, reconcile: options?.reconcile, reload };
    return () => {
      committed.current = null;
    };
  });

  React.useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- caller-provided deps drive reloads
  }, [reload, ...deps]);

  return React.useMemo(
    () => ({ ...snap, scope: resourceScope, reload, mutate }),
    [snap, resourceScope, reload, mutate],
  );
}
