import * as React from 'react';
import type { WorkspaceKind } from '@/components/layout/ConsoleShell';
import type { ConsolePhase } from '@/hooks/useConsoleSession';
import {
  ApiError,
  getAutopilotStatus,
  getCatalog,
  getClusterSnapshot,
  getOpsTelemetry,
  getRegistry,
  getShares,
  getUserTables,
  getUserVolumes,
  settle,
  toError,
} from '@/lib/api';
import { createPollingController, isAbortError, type PollingController } from '@/lib/polling';
import type {
  AutopilotStatus,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  Session,
  ShareInfo,
  TableOverviewView,
  UserVolume,
} from '@/lib/types';

/** Freshness of a polled admin source: last success and the latest failure, if any. */
export interface SyncState {
  status: 'loading' | 'live' | 'error';
  updatedAt: number | null;
  error: Error | null;
}

export const INITIAL_SYNC: SyncState = { status: 'loading', updatedAt: null, error: null };

function syncSucceeded(): SyncState {
  return { status: 'live', updatedAt: Date.now(), error: null };
}

function syncFailed(prev: SyncState, err: unknown): SyncState {
  return { status: 'error', updatedAt: prev.updatedAt, error: toError(err) };
}

export interface UseConsolePollingOptions {
  phase: ConsolePhase;
  session: Session | null;
  workspace: WorkspaceKind;
  onSessionExpired: () => void;
}

export function reportPreloadError(
  resource: string,
  err: unknown,
  signal: AbortSignal,
): void {
  if (signal.aborted || isAbortError(err)) {
    return;
  }
  console.warn(`[console] Quick Open preload failed for ${resource}:`, err);
}

export function useConsolePolling({
  phase,
  session,
  workspace,
  onSessionExpired,
}: UseConsolePollingOptions) {
  const [clusterSnapshot, setClusterSnapshot] = React.useState<ClusterSnapshot | null>(null);
  const [telemetry, setTelemetry] = React.useState<ClusterTelemetrySummary | null>(null);
  const [autopilotStatus, setAutopilotStatus] = React.useState<AutopilotStatus | null>(null);
  const [adminSync, setAdminSync] = React.useState<SyncState>(INITIAL_SYNC);
  const [telemetrySync, setTelemetrySync] = React.useState<SyncState>(INITIAL_SYNC);
  const [autopilotSync, setAutopilotSync] = React.useState<SyncState>(INITIAL_SYNC);

  const [userBuckets, setUserBuckets] = React.useState<string[]>([]);
  const [userTables, setUserTables] = React.useState<TableOverviewView[]>([]);
  const [userShares, setUserShares] = React.useState<ShareInfo[]>([]);
  const [userRepos, setUserRepos] = React.useState<string[]>([]);
  const [userVolumes, setUserVolumes] = React.useState<UserVolume[]>([]);

  const adminPollControllerRef = React.useRef<PollingController | null>(null);
  const onSessionExpiredRef = React.useRef(onSessionExpired);
  onSessionExpiredRef.current = onSessionExpired;

  React.useEffect(() => {
    if (phase !== 'ready' || !session?.is_admin) {
      adminPollControllerRef.current?.dispose();
      adminPollControllerRef.current = null;
      return;
    }

    const controller = createPollingController({
      fetcher: async (signal) => {
        // The snapshot is required; telemetry and autopilot are secondary sources whose
        // failures are kept as values (an abort still rejects through the snapshot call).
        const [snap, tel, ap] = await Promise.all([
          getClusterSnapshot({ signal }),
          settle(getOpsTelemetry('1m', { signal })),
          settle(getAutopilotStatus({ signal })),
        ]);
        return { snap, tel, ap };
      },
      onSuccess: ({ snap, tel, ap }) => {
        setClusterSnapshot(snap);
        setAdminSync(syncSucceeded());
        // A failed secondary source keeps its last good value, marked stale by its sync state.
        if (tel.ok) {
          setTelemetry(tel.value);
          setTelemetrySync(syncSucceeded());
        } else {
          setTelemetrySync((prev) => syncFailed(prev, tel.error));
        }
        if (ap.ok) {
          setAutopilotStatus(ap.value);
          setAutopilotSync(syncSucceeded());
        } else {
          setAutopilotSync((prev) => syncFailed(prev, ap.error));
        }
      },
      onError: (err) => {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          onSessionExpiredRef.current();
          return;
        }
        // Keep the last snapshot on screen; the shell marks it stale.
        setAdminSync((prev) => syncFailed(prev, err));
      },
    });
    adminPollControllerRef.current = controller;

    return () => {
      if (adminPollControllerRef.current === controller) {
        adminPollControllerRef.current = null;
      }
      controller.dispose();
    };
  }, [phase, session?.is_admin]);

  const refreshAdminState = React.useCallback(async () => {
    if (!session?.is_admin) return;
    const controller = adminPollControllerRef.current;
    if (!controller) return;
    await controller.run('supersede');
  }, [session?.is_admin]);

  React.useEffect(() => {
    if (phase !== 'ready' || !session?.is_admin || workspace !== 'admin') {
      adminPollControllerRef.current?.abort();
      return;
    }
    const controller = adminPollControllerRef.current;
    if (!controller) return;
    void controller.run('supersede');
    const timer = setInterval(() => {
      if (!document.hidden) void controller.run('single-flight');
    }, 5000);
    return () => {
      clearInterval(timer);
      controller.abort();
    };
  }, [phase, session?.is_admin, workspace]);

  // Preload lightweight user resource lists for Quick Open
  React.useEffect(() => {
    if (phase !== 'ready' || !session) return;
    const controller = new AbortController();
    const { signal } = controller;
    let active = true;
    const isCurrent = () => active && !signal.aborted;

    const preload = <T,>(
      resource: string,
      request: Promise<T>,
      onSuccess: (value: T) => void,
    ): Promise<void> =>
      request
        .then((value) => {
          if (isCurrent()) onSuccess(value);
        })
        .catch((err: unknown) => {
          if (!active) return;
          reportPreloadError(resource, err, signal);
        });

    void Promise.all([
      preload('buckets', getCatalog({}, { signal }), (r) => {
        setUserBuckets(r.buckets ?? []);
      }),
      preload('tables', getUserTables({ signal }), (r) => {
        setUserTables(r.tables ?? []);
      }),
      preload('shares', getShares({ signal }), (r) => {
        setUserShares(r.shares ?? []);
      }),
      preload('registry', getRegistry({}, { csrf: session.csrf_token, signal }), (r) => {
        setUserRepos((r.items ?? []).filter((x): x is string => typeof x === 'string'));
      }),
      preload('volumes', getUserVolumes({ signal }), (r) => {
        setUserVolumes(r.volumes ?? []);
      }),
    ]);

    return () => {
      active = false;
      controller.abort();
    };
  }, [phase, session]);

  const disposeAdminPolling = React.useCallback(() => {
    adminPollControllerRef.current?.dispose();
    adminPollControllerRef.current = null;
  }, []);

  const clearAdminData = React.useCallback(() => {
    setClusterSnapshot(null);
    setTelemetry(null);
    setAutopilotStatus(null);
    setAdminSync(INITIAL_SYNC);
    setTelemetrySync(INITIAL_SYNC);
    setAutopilotSync(INITIAL_SYNC);
  }, []);

  const inventory = React.useMemo(
    () => ({
      buckets: userBuckets,
      tables: userTables,
      shares: userShares,
      repos: userRepos,
      volumes: userVolumes,
    }),
    [userBuckets, userTables, userShares, userRepos, userVolumes],
  );

  const inventorySetters = React.useMemo(
    () => ({
      onBucketsLoaded: setUserBuckets,
      onTablesLoaded: setUserTables,
      onSharesLoaded: setUserShares,
      onReposLoaded: setUserRepos,
      onVolumesLoaded: setUserVolumes,
    }),
    [],
  );

  return {
    clusterSnapshot,
    telemetry,
    autopilotStatus,
    adminSync,
    telemetrySync,
    autopilotSync,
    inventory,
    inventorySetters,
    refreshAdminState,
    disposeAdminPolling,
    clearAdminData,
  };
}
