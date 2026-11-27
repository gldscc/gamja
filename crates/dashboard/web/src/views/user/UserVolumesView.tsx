import * as React from 'react';
import { Camera, ChevronRight, Copy, Disc, Plus, RefreshCw, RotateCcw, Search } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ApiError,
  createUserVolumeSnapshot,
  getUserVolumes,
  getUserVolumeSnapshots,
  restoreUserVolumeSnapshot,
} from '@/lib/api';
import { byteText, number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, UserVolume, VolumeSnapshot } from '@/lib/types';

export interface UserVolumesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedVolumeId: string | null;
  onSelectVolumeId: (id: string | null) => void;
  onVolumesLoaded?: (volumes: UserVolume[]) => void;
}

function MountBadge({ state }: { state?: string | null }) {
  const normalized = (state ?? '').toLowerCase();
  const cls =
    normalized === 'mounted' || normalized === 'attached'
      ? 'border-[#161616] bg-[#161616] text-[#fafafa]'
      : normalized === 'provisioning'
        ? 'border-[#fde68a] bg-[#fffbeb] text-[#92400e]'
        : 'border-[#e7e7e7] bg-[#f3f3f3] text-[#161616]';
  return (
    <span className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${cls}`}>
      {state || '-'}
    </span>
  );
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
  const [filter, setFilter] = React.useState('');
  const [volPage, setVolPage] = React.useState(1);
  const [volPageSize, setVolPageSize] = React.useState(10);
  const [loading, setLoading] = React.useState(true);

  const [snapshots, setSnapshots] = React.useState<VolumeSnapshot[]>([]);
  const [snapLoading, setSnapLoading] = React.useState(false);
  const [snapPage, setSnapPage] = React.useState(1);
  const [snapPageSize, setSnapPageSize] = React.useState(10);

  const [createSnapOpen, setCreateSnapOpen] = React.useState(false);
  const [snapName, setSnapName] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [restoreTarget, setRestoreTarget] = React.useState<VolumeSnapshot | null>(null);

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
        setSnapPage(1);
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

  async function handleCreateSnapshot(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedVolumeId || !snapName.trim() || busy) return;
    setBusy(true);
    try {
      await createUserVolumeSnapshot(selectedVolumeId, snapName.trim(), csrfToken);
      toast(`Snapshot ${snapName.trim()} created.`, 'success');
      setCreateSnapOpen(false);
      setSnapName('');
      await loadSnapshots(selectedVolumeId);
    } catch (err) {
      toast(
        err instanceof ApiError ? `Snapshot failed (${err.status}).` : 'Snapshot failed.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleRestoreSnapshot() {
    if (!selectedVolumeId || !restoreTarget || busy) return;
    setBusy(true);
    try {
      await restoreUserVolumeSnapshot(selectedVolumeId, restoreTarget.snap_id, csrfToken);
      toast(`Restored snapshot ${restoreTarget.snap_id}.`, 'success');
      setRestoreTarget(null);
      await loadSnapshots(selectedVolumeId);
      await loadVolumes();
    } catch (err) {
      toast(
        err instanceof ApiError ? `Restore failed (${err.status}).` : 'Restore failed.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  // Volume detail + COW snapshots view
  if (selectedVolumeId) {
    const vol = activeVolume ?? {
      id: selectedVolumeId,
      capacity_bytes: 0,
      tier: 'nvme',
      mount_state: 'unknown',
      storage_class: 'gamja-block',
      pvc_name: selectedVolumeId,
      namespace: 'default',
    };
    const pagedSnaps = paginateSlice(snapshots, snapPage, snapPageSize);
    const scName = vol.storage_class || 'gamja-block';
    const pvcName = vol.pvc_name || vol.id;
    const capGiB = Math.max(1, Math.round((vol.capacity_bytes || 10 * 1024 ** 3) / 1024 ** 3));

    const storageClassYaml = `apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: ${scName}
provisioner: block.csi.gamja.io
allowVolumeExpansion: true
volumeBindingMode: WaitForFirstConsumer
parameters:
  tier: ${vol.tier || 'hot'}`;

    const pvcYaml = `apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: ${pvcName}
  namespace: ${vol.namespace || 'default'}
spec:
  accessModes:
    - ReadWriteOnce
  storageClassName: ${scName}
  resources:
    requests:
      storage: ${capGiB}Gi`;

    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs">
            <Button variant="secondary" size="sm" onClick={() => onSelectVolumeId(null)}>
              {t('user.volumes', undefined, locale)}
            </Button>
            <span className="text-[#595959]">/</span>
            <span className="font-mono-gamja font-semibold text-[#161616]">{pvcName}</span>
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
              onClick={() => void loadSnapshots(selectedVolumeId)}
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
              <div className="text-[11px] font-medium text-[#595959]">Capacity</div>
              <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
                {byteText(vol.capacity_bytes)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-[#595959]">Tier</div>
              <div className="mt-1 font-mono-gamja text-base font-semibold uppercase">
                {vol.tier || '-'}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-[#595959]">Mount State</div>
              <div className="mt-1">
                <MountBadge state={vol.mount_state} />
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-[#595959]">Attached Node</div>
              <div className="mt-1 truncate font-mono-gamja text-xs font-medium">
                {vol.attached_node || '-'}
              </div>
            </CardContent>
          </Card>
        </div>

        <Card className="overflow-hidden">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Camera className="h-4 w-4 text-[#595959]" />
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
                  <TableCell colSpan={5} className="py-8 text-center text-xs text-[#595959]">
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
                    <TableCell className="font-mono-gamja text-xs text-[#595959]">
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

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Kubernetes StorageClass YAML</CardTitle>
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  void navigator.clipboard
                    .writeText(storageClassYaml)
                    .then(() => toast('StorageClass YAML copied.'))
                }
              >
                <Copy className="h-3.5 w-3.5" />
                <span>Copy</span>
              </Button>
            </CardHeader>
            <CardContent>
              <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-[11px] text-[#161616]">
                {storageClassYaml}
              </pre>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Kubernetes PVC YAML</CardTitle>
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  void navigator.clipboard
                    .writeText(pvcYaml)
                    .then(() => toast('PVC YAML copied.'))
                }
              >
                <Copy className="h-3.5 w-3.5" />
                <span>Copy</span>
              </Button>
            </CardHeader>
            <CardContent>
              <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-[11px] text-[#161616]">
                {pvcYaml}
              </pre>
            </CardContent>
          </Card>
        </div>

        <Dialog open={createSnapOpen} onOpenChange={setCreateSnapOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Create COW Snapshot</DialogTitle>
              <DialogDescription>Volume: {vol.id}</DialogDescription>
            </DialogHeader>
            <form onSubmit={handleCreateSnapshot} className="space-y-3">
              <Input
                required
                value={snapName}
                onChange={(e) => setSnapName(e.target.value)}
                placeholder="snap-pre-upgrade"
                className="font-mono-gamja"
              />
              <DialogFooter>
                <Button variant="secondary" onClick={() => setCreateSnapOpen(false)}>
                  {t('op.cancel', undefined, locale)}
                </Button>
                <Button type="submit" variant="primary" disabled={busy || !snapName.trim()}>
                  {t('user.create', undefined, locale)}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        <AlertDialog
          open={Boolean(restoreTarget)}
          onOpenChange={(open) => {
            if (!open) setRestoreTarget(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Restore COW snapshot</AlertDialogTitle>
              <AlertDialogDescription>
                Restore volume {vol.id} to snapshot {restoreTarget?.snap_id}?
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
              <AlertDialogAction variant="danger" onClick={() => void handleRestoreSnapshot()}>
                {t('user.restore', undefined, locale)}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    );
  }

  // Volumes list view
  const filtered = volumes.filter((v) =>
    `${v.id ?? ''} ${v.pvc_name ?? ''} ${v.tier ?? ''} ${v.mount_state ?? ''}`
      .toLowerCase()
      .includes(filter.trim().toLowerCase()),
  );
  const paged = paginateSlice(filtered, volPage, volPageSize);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="text-[11px] font-medium text-[#595959]">CSI Volumes</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
              {number(volumes.length)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-[11px] font-medium text-[#595959]">Total Provisioned</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
              {byteText(volumes.reduce((acc, v) => acc + (v.capacity_bytes || 0), 0))}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-[11px] font-medium text-[#595959]">Mounted</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
              {number(
                volumes.filter(
                  (v) =>
                    (v.mount_state ?? '').toLowerCase() === 'mounted' ||
                    (v.mount_state ?? '').toLowerCase() === 'attached',
                ).length,
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.volumes', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#595959]" />
              <Input
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value);
                  setVolPage(1);
                }}
                placeholder={t('filter.search', undefined, locale)}
                aria-label="Filter block volumes"
                className="pl-8 text-xs"
              />
            </div>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void loadVolumes()}
              disabled={loading}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t('nav.refresh', undefined, locale)}</span>
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Volume / PVC</TableHead>
              <TableHead>Capacity</TableHead>
              <TableHead>Tier</TableHead>
              <TableHead>Mount State</TableHead>
              <TableHead>Node</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-8 text-center text-xs text-[#595959]">
                  {loading ? 'Loading volumes...' : 'No CSI volumes found in this scope.'}
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((vol) => (
                <TableRow key={vol.id}>
                  <TableCell>
                    <button
                      type="button"
                      onClick={() => onSelectVolumeId(vol.id)}
                      className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-[#161616] hover:underline"
                    >
                      <Disc className="h-3.5 w-3.5 text-[#595959]" />
                      <span>{vol.pvc_name || vol.id}</span>
                      <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                    </button>
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {byteText(vol.capacity_bytes)}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs uppercase text-[#595959]">
                    {vol.tier || '-'}
                  </TableCell>
                  <TableCell>
                    <MountBadge state={vol.mount_state} />
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs text-[#595959]">
                    {vol.attached_node || '-'}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={volPageSize}
          onPageChange={setVolPage}
          onPageSizeChange={setVolPageSize}
          ariaLabel="Block volumes pagination"
        />
      </Card>
    </div>
  );
}
