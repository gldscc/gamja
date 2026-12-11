import * as React from 'react';
import { ArrowLeft, RefreshCw } from 'lucide-react';
import { useToast } from '@/components/shared/notifications';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { useResource } from '@/hooks/useResource';
import { loadUserVolumesInventory } from '@/hooks/useUserInventory';
import {
  ApiError,
  createUserVolumeSnapshot,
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
  const inventory = useResource(loadUserVolumesInventory, []);
  const { data: volumes, reload: loadVolumes, refreshing: loading } = inventory;
  const [snapshots, setSnapshots] = React.useState<VolumeSnapshot[]>([]);
  const [snapLoading, setSnapLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const snapshotsReq = useLatestRequest();

  React.useEffect(() => {
    if (volumes) onVolumesLoaded?.(volumes);
  }, [volumes, onVolumesLoaded]);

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
    if (selectedVolumeId) {
      void loadSnapshots(selectedVolumeId);
    } else {
      snapshotsReq.invalidate();
      setSnapLoading(false);
      setSnapshots([]);
    }
  }, [selectedVolumeId, loadSnapshots, snapshotsReq]);

  const activeVolume = React.useMemo(
    () => volumes?.find((v) => v.id === selectedVolumeId) ?? null,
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

  const subject = t('user.volumes', undefined, locale);
  return (
    <div className="space-y-4">
      {selectedVolumeId && !activeVolume && (
        <div className="flex items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={() => onSelectVolumeId(null)} icon={ArrowLeft}>
            {subject}
          </Button>
          <span className="text-muted">/</span>
          <span className="font-code font-semibold text-ink">{selectedVolumeId}</span>
        </div>
      )}
      <ResourceView resource={inventory} subject={subject}>
        {(list) => {
          if (!selectedVolumeId) {
            return (
              <VolumeListView
                volumes={list}
                locale={locale}
                loading={loading}
                onSelectVolumeId={onSelectVolumeId}
                onRefresh={() => void loadVolumes()}
              />
            );
          }
          if (!activeVolume) {
            return (
              <EmptyState
                title={t('volumes.selected_not_found', 'Selected volume was not found.', locale)}
                action={
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void loadVolumes()}
                    disabled={loading}
                    icon={RefreshCw}
                  >
                    {t('nav.refresh', undefined, locale)}
                  </Button>
                }
              />
            );
          }
          return (
            <VolumeDetailView
              volume={activeVolume}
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
        }}
      </ResourceView>
    </div>
  );
}
