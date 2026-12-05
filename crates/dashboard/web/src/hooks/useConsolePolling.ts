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
        const [snap, tel, ap] = await Promise.all([
          getClusterSnapshot({ signal }),
          getOpsTelemetry('1m', { signal }).catch((err) => {
            if (isAbortError(err) || signal.aborted) throw err;
            return null;
          }),
          getAutopilotStatus({ signal }).catch((err) => {
            if (isAbortError(err) || signal.aborted) throw err;
            return null;
          }),
        ]);
        return { snap, tel, ap };
      },
      onSuccess: ({ snap, tel, ap }) => {
        setClusterSnapshot(snap);
        setTelemetry(tel);
        setAutopilotStatus(ap);
      },
      onError: (err) => {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          onSessionExpiredRef.current();
        }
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
    inventory,
    inventorySetters,
    refreshAdminState,
    disposeAdminPolling,
    clearAdminData,
  };
}
