import * as React from 'react';
import type { WorkspaceKind } from '@/components/layout/ConsoleShell';
import type { ConsolePhase } from '@/hooks/useConsoleSession';
import {
  ApiError,
  getAutopilotStatus,
  getClusterSnapshot,
  getOpsTelemetry,
  toError,
} from '@/lib/api';
import {
  createPollingController,
  createPollingGroup,
  type PollingController,
  type PollingGroup,
} from '@/lib/polling';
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
  /** Request ordering evidence for sources that reconcile guarded mutations. */
  requestOrder?: {
    sequence: number;
    getCurrentSequence: () => number | undefined;
  };
}

type AutopilotSyncState = SyncState & Required<Pick<SyncState, 'requestOrder'>>;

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
  const autopilotControllerRef = React.useRef<PollingController | null>(null);
  const getCurrentAutopilotSequence = React.useCallback(
    () => autopilotControllerRef.current?.getSequence(),
    [],
  );
  const initialAutopilotSync = React.useMemo<AutopilotSyncState>(() => ({
    ...INITIAL_SYNC,
    requestOrder: { sequence: 0, getCurrentSequence: getCurrentAutopilotSequence },
  }), [getCurrentAutopilotSequence]);
  const [autopilotSync, setAutopilotSync] = React.useState<AutopilotSyncState>(initialAutopilotSync);

  const adminPollGroupRef = React.useRef<PollingGroup | null>(null);
  const onSessionExpiredRef = React.useRef(onSessionExpired);
  onSessionExpiredRef.current = onSessionExpired;

  React.useEffect(() => {
    if (phase !== 'ready' || !session?.is_admin) {
      adminPollGroupRef.current?.dispose();
      adminPollGroupRef.current = null;
      return;
    }

    const snapshotController = createPollingController({
      fetcher: (signal) => getClusterSnapshot({ signal }),
      onSuccess: (snap) => {
        setClusterSnapshot(snap);
        setAdminSync(syncSucceeded());
      },
      onError: (err) => {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          group.abort();
          onSessionExpiredRef.current();
          return;
        }
        // Keep the last snapshot on screen; the shell marks it stale.
        setAdminSync((prev) => syncFailed(prev, err));
      },
    });
    const telemetryController = createPollingController({
      fetcher: (signal) => getOpsTelemetry('1m', { signal }),
      onSuccess: (tel) => {
        setTelemetry(tel);
        setTelemetrySync(syncSucceeded());
      },
      onError: (err) => {
        setTelemetrySync((prev) => syncFailed(prev, err));
      },
    });
    const autopilotController: PollingController = createPollingController({
      fetcher: (signal) => getAutopilotStatus({ signal }),
      onSuccess: (ap) => {
        setAutopilotStatus(ap);
        setAutopilotSync({
          ...syncSucceeded(),
          requestOrder: {
            sequence: autopilotController.getSequence(),
            getCurrentSequence: getCurrentAutopilotSequence,
          },
        });
      },
      onError: (err) => {
        setAutopilotSync((prev) => ({ ...syncFailed(prev, err), requestOrder: prev.requestOrder }));
      },
    });
    const group = createPollingGroup([
      snapshotController,
      telemetryController,
      autopilotController,
    ]);
    adminPollGroupRef.current = group;
    autopilotControllerRef.current = autopilotController;

    return () => {
      if (adminPollGroupRef.current === group) {
        adminPollGroupRef.current = null;
      }
      if (autopilotControllerRef.current === autopilotController) {
        autopilotControllerRef.current = null;
      }
      group.dispose();
    };
  }, [phase, session?.is_admin, getCurrentAutopilotSequence]);

  const refreshAdminState = React.useCallback(async () => {
    if (!session?.is_admin) return;
    const group = adminPollGroupRef.current;
    if (!group) return;
    await group.run('supersede');
  }, [session?.is_admin]);

  React.useEffect(() => {
    if (phase !== 'ready' || !session?.is_admin || workspace !== 'admin') {
      adminPollGroupRef.current?.abort();
      return;
    }
    const group = adminPollGroupRef.current;
    if (!group) return;
    void group.run('supersede');
    const timer = setInterval(() => {
      if (!document.hidden) void group.run('single-flight');
    }, 5000);
    return () => {
      clearInterval(timer);
      group.abort();
    };
  }, [phase, session?.is_admin, workspace]);

  const disposeAdminPolling = React.useCallback(() => {
    adminPollGroupRef.current?.dispose();
    adminPollGroupRef.current = null;
    autopilotControllerRef.current = null;
  }, []);

  const clearAdminData = React.useCallback(() => {
    setClusterSnapshot(null);
    setTelemetry(null);
    setAutopilotStatus(null);
    setAdminSync(INITIAL_SYNC);
    setTelemetrySync(INITIAL_SYNC);
    setAutopilotSync(initialAutopilotSync);
  }, [initialAutopilotSync]);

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
