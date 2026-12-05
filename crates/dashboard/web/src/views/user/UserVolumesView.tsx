import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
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
import { t } from '@/lib/i18n';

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
  const volumesReq = useLatestRequest();
  const snapshotsReq = useLatestRequest();

  const loadVolumes = React.useCallback(async () => {
    setLoading(true);
    await volumesReq.run(
      () => getUserVolumes(),
      (res) => {
        const list = res.volumes ?? [];
        setVolumes(list);
        onVolumesLoaded?.(list);
      },
      (err) => {
        if (!(err instanceof ApiError && err.status === 404)) {
          toast(t('volumes.load_failed', undefined, locale), 'error');
        }
        setVolumes([]);
      },
      () => setLoading(false),
    );
  }, [onVolumesLoaded, toast, volumesReq, locale]);

  const loadSnapshots = React.useCallback(
    async (volumeId: string) => {
      setSnapLoading(true);
      await snapshotsReq.run(
        () => getUserVolumeSnapshots(volumeId),
        (res) => setSnapshots(res.snapshots ?? []),
        (err) => {
          if (!(err instanceof ApiError && err.status === 404)) {
            toast(t('volumes.snapshots_load_failed', undefined, locale), 'error');
          }
          setSnapshots([]);
        },
        () => setSnapLoading(false),
      );
    },
    [snapshotsReq, toast, locale],
  );

  React.useEffect(() => {
    void loadVolumes();
  }, [loadVolumes]);

  React.useEffect(() => {
    if (selectedVolumeId) {
      void loadSnapshots(selectedVolumeId);
    } else {
      snapshotsReq.invalidate();
      setSnapLoading(false);
      setSnapshots([]);
    }
  }, [selectedVolumeId, loadSnapshots, snapshotsReq]);

  const activeVolume = React.useMemo(
    () => volumes.find((v) => v.id === selectedVolumeId) ?? null,
    [volumes, selectedVolumeId],
  );

  async function handleCreateSnapshot(name: string): Promise<boolean> {
    if (!selectedVolumeId || !name || busy) return false;
    setBusy(true);
    try {
      await createUserVolumeSnapshot(selectedVolumeId, name, csrfToken);
      toast(t('volumes.snapshot_created', { name }, locale), 'success');
      await loadSnapshots(selectedVolumeId);
      return true;
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('volumes.snapshot_failed_status', { status: err.status }, locale)
          : t('volumes.snapshot_failed', undefined, locale),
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
      toast(t('volumes.restored', { id: target.snap_id }, locale), 'success');
      await loadSnapshots(selectedVolumeId);
      await loadVolumes();
      return true;
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('volumes.restore_failed_status', { status: err.status }, locale)
          : t('volumes.restore_failed', undefined, locale),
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
