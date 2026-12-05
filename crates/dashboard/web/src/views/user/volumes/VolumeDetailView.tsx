import * as React from 'react';
import { Camera, Plus, RefreshCw, RotateCcw } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { byteText, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, UserVolume, VolumeSnapshot } from '@/lib/types';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { VolumeK8sYamlCards } from './VolumeK8sYamlCards';
import { VolumeSnapshotDialogs } from './VolumeSnapshotDialogs';

export interface VolumeDetailViewProps {
  volume: UserVolume;
  locale: Locale;
  snapshots: VolumeSnapshot[];
  snapLoading: boolean;
  busy: boolean;
  onBack: () => void;
  onRefreshSnapshots: () => void;
  onCreateSnapshot: (name: string) => Promise<boolean>;
  onRestoreSnapshot: (snap: VolumeSnapshot) => Promise<boolean>;
}

export function VolumeDetailView({
  volume,
  locale,
  snapshots,
  snapLoading,
  busy,
  onBack,
  onRefreshSnapshots,
  onCreateSnapshot,
  onRestoreSnapshot,
}: VolumeDetailViewProps) {
  const [snapPage, setSnapPage] = React.useState(1);
  const [snapPageSize, setSnapPageSize] = React.useState(10);
  const [createSnapOpen, setCreateSnapOpen] = React.useState(false);
  const [snapName, setSnapName] = React.useState('');
  const [restoreTarget, setRestoreTarget] = React.useState<VolumeSnapshot | null>(null);

  React.useEffect(() => {
    setSnapPage(1);
  }, [volume.id, snapshots]);

  const pagedSnaps = paginateSlice(snapshots, snapPage, snapPageSize);
  const pvcName = volume.pvc_name || volume.id;

  async function handleCreateSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = snapName.trim();
    if (!trimmed || busy) return;
    const ok = await onCreateSnapshot(trimmed);
    if (ok) {
      setCreateSnapOpen(false);
      setSnapName('');
    }
  }

  async function handleConfirmRestore() {
    if (!restoreTarget || busy) return;
    const ok = await onRestoreSnapshot(restoreTarget);
    if (ok) {
      setRestoreTarget(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={onBack}>
            {t('user.volumes', undefined, locale)}
          </Button>
          <span className="text-muted">/</span>
          <span className="font-mono-gamja font-semibold text-ink">{pvcName}</span>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="primary"
            size="sm"
            onClick={() => {
              setSnapName(`snap-${Date.now()}`);
              setCreateSnapOpen(true);
            }}
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Create COW Snapshot</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={onRefreshSnapshots}
            disabled={snapLoading}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t('nav.refresh', undefined, locale)}</span>
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Card>
          <CardContent className="p-3.5">
            <div className="text-2xs font-medium text-muted">Capacity</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {byteText(volume.capacity_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-2xs font-medium text-muted">Tier</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold uppercase">
              {volume.tier || '-'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-2xs font-medium text-muted">Mount State</div>
            <div className="mt-1">
              <StatusLabel state={(volume.mount_state ?? '').toLowerCase()} label={volume.mount_state || '-'} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-2xs font-medium text-muted">Attached Node</div>
            <div className="mt-1 truncate font-mono-gamja text-xs font-medium">
              {volume.attached_node || '-'}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Camera className="h-4 w-4 text-muted" />
            <span>{t('user.snapshots', undefined, locale)}</span>
          </CardTitle>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Snapshot ID</TableHead>
              <TableHead>Name</TableHead>
              <TableHead>Size</TableHead>
              <TableHead>Created</TableHead>
              <TableHead className="text-right">Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedSnaps.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-8 text-center text-xs text-muted">
                  {snapLoading ? 'Loading snapshots...' : 'No COW snapshots created.'}
                </TableCell>
              </TableRow>
            ) : (
              pagedSnaps.rows.map((snap) => (
                <TableRow key={snap.snap_id}>
                  <TableCell className="font-mono-gamja text-xs font-medium">
                    {snap.snap_id}
                  </TableCell>
                  <TableCell className="text-xs">{snap.name || '-'}</TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {byteText(snap.size_bytes)}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs text-muted">
                    {utcTimestamp(snap.created_at_ms)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => setRestoreTarget(snap)}
                      disabled={busy}
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      <span>{t('user.restore', undefined, locale)}</span>
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={snapshots.length}
          page={pagedSnaps.window.page}
          pageSize={snapPageSize}
          onPageChange={setSnapPage}
          onPageSizeChange={setSnapPageSize}
          ariaLabel="Volume snapshots pagination"
        />
      </Card>

      <VolumeK8sYamlCards volume={volume} />

      <VolumeSnapshotDialogs
        volumeId={volume.id}
        locale={locale}
        createOpen={createSnapOpen}
        snapName={snapName}
        busy={busy}
        restoreTarget={restoreTarget}
        onCreateOpenChange={setCreateSnapOpen}
        onSnapNameChange={setSnapName}
        onCreateSubmit={(e) => void handleCreateSubmit(e)}
        onRestoreTargetChange={setRestoreTarget}
        onConfirmRestore={() => void handleConfirmRestore()}
      />
    </div>
  );
}
