import * as React from 'react';
import type { WorkspaceKind } from '@/components/layout/ConsoleShell';
import type { ConsolePhase } from '@/hooks/useConsoleSession';
import {
  ApiError,
  getAutopilotStatus,
  getClusterSnapshot,
  getOpsTelemetry,
  settle,
  toError,
} from '@/lib/api';
import { createPollingController, type PollingController } from '@/lib/polling';
import type {
  AutopilotStatus,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  Session,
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

  return {
    clusterSnapshot,
    telemetry,
    autopilotStatus,
    adminSync,
    telemetrySync,
    autopilotSync,
    refreshAdminState,
    disposeAdminPolling,
    clearAdminData,
  };
}
