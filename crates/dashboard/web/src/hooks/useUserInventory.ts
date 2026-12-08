import * as React from 'react';
import type { ConsolePhase } from '@/hooks/useConsoleSession';
import {
  getCatalog,
  getRegistry,
  getShares,
  getUserTables,
  getUserVolumes,
} from '@/lib/api';
import { isAbortError } from '@/lib/polling';
import type { Session, ShareInfo, TableOverviewView, UserVolume } from '@/lib/types';

export interface UserSelectionState {
  bucket: string | null;
  tableName: string | null;
  shareId: string | null;
  repo: string | null;
  volumeId: string | null;
}

export interface UserInventoryData {
  buckets: string[];
  tables: TableOverviewView[];
  shares: ShareInfo[];
  repos: string[];
  volumes: UserVolume[];
}

export interface UserInventoryCallbacks {
  onBucketsLoaded: (buckets: string[]) => void;
  onTablesLoaded: (tables: TableOverviewView[]) => void;
  onSharesLoaded: (shares: ShareInfo[]) => void;
  onReposLoaded: (repos: string[]) => void;
  onVolumesLoaded: (volumes: UserVolume[]) => void;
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

export function useUserInventory({
  phase,
  session,
}: {
  phase: ConsolePhase;
  session: Session | null;
}) {
  const [userBuckets, setUserBuckets] = React.useState<string[]>([]);
  const [userTables, setUserTables] = React.useState<TableOverviewView[]>([]);
  const [userShares, setUserShares] = React.useState<ShareInfo[]>([]);
  const [userRepos, setUserRepos] = React.useState<string[]>([]);
  const [userVolumes, setUserVolumes] = React.useState<UserVolume[]>([]);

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

  const inventory: UserInventoryData = React.useMemo(
    () => ({
      buckets: userBuckets,
      tables: userTables,
      shares: userShares,
      repos: userRepos,
      volumes: userVolumes,
    }),
    [userBuckets, userTables, userShares, userRepos, userVolumes],
  );

  const inventorySetters: UserInventoryCallbacks = React.useMemo(
    () => ({
      onBucketsLoaded: setUserBuckets,
      onTablesLoaded: setUserTables,
      onSharesLoaded: setUserShares,
      onReposLoaded: setUserRepos,
      onVolumesLoaded: setUserVolumes,
    }),
    [],
  );

  return { inventory, inventorySetters };
}
