import * as React from 'react';
import { useToast } from '@/components/shared/ToastProvider';
import {
  ApiError,
  createUserVolumeSnapshot,
  getUserVolumes,
  getUserVolumeSnapshots,
  restoreUserVolumeSnapshot,
} from '@/lib/api';
import type { Locale, UserVolume, VolumeSnapshot } from '@/lib/types';
import { VolumeDetailView } from './volumes/VolumeDetailView';
import { VolumeListView } from './volumes/VolumeListView';

export interface UserVolumesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedVolumeId: string | null;
  onSelectVolumeId: (id: string | null) => void;
  onVolumesLoaded?: (volumes: UserVolume[]) => void;
}

export function UserVolumesView({
  csrfToken,
  locale,
  selectedVolumeId,
  onSelectVolumeId,
  onVolumesLoaded,
}: UserVolumesViewProps) {
  const { toast } = useToast();
  const [volumes, setVolumes] = React.useState<UserVolume[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [snapshots, setSnapshots] = React.useState<VolumeSnapshot[]>([]);
  const [snapLoading, setSnapLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  const loadVolumes = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await getUserVolumes();
      const list = res.volumes ?? [];
      setVolumes(list);
      onVolumesLoaded?.(list);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 404)) {
        toast('Failed to load block volumes.', 'error');
      }
      setVolumes([]);
    } finally {
      setLoading(false);
    }
  }, [onVolumesLoaded, toast]);

  const loadSnapshots = React.useCallback(
    async (volumeId: string) => {
      setSnapLoading(true);
      try {
        const res = await getUserVolumeSnapshots(volumeId);
        setSnapshots(res.snapshots ?? []);
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 404)) {
          toast('Failed to load COW snapshots.', 'error');
        }
        setSnapshots([]);
      } finally {
        setSnapLoading(false);
      }
    },
    [toast],
  );

  React.useEffect(() => {
    void loadVolumes();
  }, [loadVolumes]);

  React.useEffect(() => {
    if (selectedVolumeId) {
      void loadSnapshots(selectedVolumeId);
    } else {
      setSnapshots([]);
    }
  }, [selectedVolumeId, loadSnapshots]);

  const activeVolume = React.useMemo(
    () => volumes.find((v) => v.id === selectedVolumeId) ?? null,
    [volumes, selectedVolumeId],
  );

  async function handleCreateSnapshot(name: string): Promise<boolean> {
    if (!selectedVolumeId || !name || busy) return false;
    setBusy(true);
    try {
      await createUserVolumeSnapshot(selectedVolumeId, name, csrfToken);
      toast(`Snapshot ${name} created.`, 'success');
      await loadSnapshots(selectedVolumeId);
      return true;
    } catch (err) {
      toast(
        err instanceof ApiError ? `Snapshot failed (${err.status}).` : 'Snapshot failed.',
        'error',
      );
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleRestoreSnapshot(target: VolumeSnapshot): Promise<boolean> {
    if (!selectedVolumeId || busy) return false;
    setBusy(true);
    try {
      await restoreUserVolumeSnapshot(selectedVolumeId, target.snap_id, csrfToken);
      toast(`Restored snapshot ${target.snap_id}.`, 'success');
      await loadSnapshots(selectedVolumeId);
      await loadVolumes();
      return true;
    } catch (err) {
      toast(
        err instanceof ApiError ? `Restore failed (${err.status}).` : 'Restore failed.',
        'error',
      );
      return false;
    } finally {
      setBusy(false);
    }
  }

  if (selectedVolumeId) {
    const vol: UserVolume = activeVolume ?? {
      id: selectedVolumeId,
      capacity_bytes: 0,
      tier: 'nvme',
      mount_state: 'unknown',
      storage_class: 'gamja-block',
      pvc_name: selectedVolumeId,
      namespace: 'default',
    };
    return (
      <VolumeDetailView
        volume={vol}
        locale={locale}
        snapshots={snapshots}
        snapLoading={snapLoading}
        busy={busy}
        onBack={() => onSelectVolumeId(null)}
        onRefreshSnapshots={() => void loadSnapshots(selectedVolumeId)}
        onCreateSnapshot={handleCreateSnapshot}
        onRestoreSnapshot={handleRestoreSnapshot}
      />
    );
  }

  return (
    <VolumeListView
      volumes={volumes}
      locale={locale}
      loading={loading}
      onSelectVolumeId={onSelectVolumeId}
      onRefresh={() => void loadVolumes()}
    />
  );
}
