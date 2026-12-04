import * as React from 'react';
import { Copy, FolderTree, Layers, Trash2 } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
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
  createUserProjection,
  deleteUserProjection,
  getUserEndpoints,
  listUserProjections,
} from '@/lib/api';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  Locale,
  ProjectionMode,
  ProjectionRef,
  ProjectionSource,
  UserEndpointsResponse,
} from '@/lib/types';

export interface ProjectionMountTarget {
  kind: 's3_bucket' | 'oci_repository_tag';
  bucketOrRepo: string;
  prefixOrRef: string;
}

export interface ProjectionMountSectionProps {
  csrfToken: string;
  locale: Locale;
  sourceKind: 's3_bucket' | 'oci_repository_tag';
  defaultTarget?: ProjectionMountTarget | null;
  mountOpen: boolean;
  onMountOpenChange: (open: boolean) => void;
}

function sanitizeId(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return (cleaned || 'view').slice(0, 64);
}

export function formatProjectionSource(source: ProjectionSource): string {
  if (source.kind === 's3_bucket') {
    return source.prefix ? `s3://${source.bucket}/${source.prefix}` : `s3://${source.bucket}`;
  }
  return `oci://${source.repository}:${source.reference}`;
}

export function ProjectionMountSection({
  csrfToken,
  locale,
  sourceKind,
  defaultTarget,
  mountOpen,
  onMountOpenChange,
}: ProjectionMountSectionProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [projections, setProjections] = React.useState<ProjectionRef[]>([]);
  const [endpoints, setEndpoints] = React.useState<UserEndpointsResponse | null>(null);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const [busy, setBusy] = React.useState(false);

  const [projectionId, setProjectionId] = React.useState('');
  const [exportPath, setExportPath] = React.useState('');
  const [targetName, setTargetName] = React.useState('');
  const [prefixOrRef, setPrefixOrRef] = React.useState('');
  const [modeKind, setModeKind] = React.useState<'read_only' | 'cow_branch_overlay'>('read_only');
  const [branchId, setBranchId] = React.useState('');
  const projectionsReq = useLatestRequest();

  const loadProjections = React.useCallback(async () => {
    await projectionsReq.run(
      () =>
        Promise.all([
          Promise.resolve(listUserProjections(sourceKind)).then((v) => (Array.isArray(v) ? v : [])),
          Promise.resolve(getUserEndpoints()).catch(() => null),
        ]),
      ([list, ep]) => {
        setProjections(list);
        setEndpoints(ep ?? null);
      },
      () => setProjections([]),
    );
  }, [projectionsReq, sourceKind]);

  React.useEffect(() => {
    void loadProjections();
  }, [loadProjections]);

  const defaultBucketOrRepo = defaultTarget?.bucketOrRepo ?? '';
  const defaultPrefixOrRef =
    defaultTarget?.prefixOrRef ?? (sourceKind === 'oci_repository_tag' ? 'latest' : '');

  React.useEffect(() => {
    if (!mountOpen) return;
    const baseName = defaultBucketOrRepo;
    const sub = defaultPrefixOrRef;
    const idPrefix = sourceKind === 's3_bucket' ? 's3' : 'oci';
    const cleanTarget = sanitizeId(baseName || 'mount');
    setTargetName(baseName);
    setPrefixOrRef(sub);
    setProjectionId(`proj-${idPrefix}-${cleanTarget}`);
    setExportPath(
      baseName
        ? `/${idPrefix}/${baseName.replace(/^\/+/, '')}`
        : `/${idPrefix}/view`,
    );
    setModeKind('read_only');
    setBranchId(`exp/${cleanTarget}`);
  }, [mountOpen, defaultBucketOrRepo, defaultPrefixOrRef, sourceKind]);

  const visibleProjections = React.useMemo(() => {
    if (!defaultBucketOrRepo) return projections;
    return projections.filter((p) =>
      p.source.kind === 's3_bucket'
        ? p.source.bucket === defaultBucketOrRepo
        : p.source.repository === defaultBucketOrRepo,
    );
  }, [projections, defaultBucketOrRepo]);

  const paged = paginateSlice(visibleProjections, page, pageSize);

  async function handleMount(event: React.FormEvent) {
    event.preventDefault();
    if (!projectionId.trim() || !exportPath.trim() || !targetName.trim() || busy) return;
    setBusy(true);
    try {
      const source: ProjectionSource =
        sourceKind === 's3_bucket'
          ? {
              kind: 's3_bucket',
              bucket: targetName.trim(),
              prefix: prefixOrRef.trim().replace(/^\/+/, ''),
            }
          : {
              kind: 'oci_repository_tag',
              repository: targetName.trim(),
              reference: prefixOrRef.trim() || 'latest',
            };
      const mode: ProjectionMode =
        modeKind === 'cow_branch_overlay'
          ? {
              kind: 'cow_branch_overlay',
              branch_id: branchId.trim() || `proj/${projectionId.trim()}`,
            }
          : { kind: 'read_only' };
      await createUserProjection(
        {
          projection_id: projectionId.trim(),
          export_path: exportPath.trim(),
          source,
          mode,
        },
        csrfToken,
      );
      toast(`Mounted ${projectionId.trim()} at ${exportPath.trim()}`, 'success');
      onMountOpenChange(false);
      await loadProjections();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        toast('Access denied for projection source.', 'error');
      } else if (err instanceof ApiError && err.status === 409) {
        toast('Projection ID already exists.', 'error');
      } else {
        toast('Failed to mount unified projection.', 'error');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleUnmount(id: string) {
    if (busy) return;
    setBusy(true);
    try {
      await deleteUserProjection(id, csrfToken);
      toast(`Unmounted ${id}`, 'success');
      await loadProjections();
    } catch (err) {
      toast(
        err instanceof ApiError && err.status === 403
          ? 'Access denied for unmount.'
          : 'Failed to unmount projection.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  function copyExportPath(p: ProjectionRef) {
    const nfsPrefix = endpoints?.nfs ? `${endpoints.nfs.replace(/\/+$/, '')}:` : '';
    const text = nfsPrefix ? `${nfsPrefix}${p.export_path}` : p.export_path;
    void copy(text, { onSuccess: () => toast(`Copied ${text}`) });
  }

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-[#595959]" />
            <span>{t('projections.title', undefined, locale)}</span>
          </CardTitle>
          <div className="flex items-center gap-2 text-[11px] font-mono-gamja text-[#595959]">
            {endpoints?.nfs && <span>NFS: {endpoints.nfs}</span>}
            {endpoints?.webdav && <span>WebDAV: {endpoints.webdav}</span>}
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('projections.id', undefined, locale)}</TableHead>
              <TableHead>{t('projections.source', undefined, locale)}</TableHead>
              <TableHead>{t('projections.export_path', undefined, locale)}</TableHead>
              <TableHead>{t('projections.mode', undefined, locale)}</TableHead>
              <TableHead>{t('projections.copied_bytes', undefined, locale)}</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className="py-6 text-center text-xs text-[#595959]">
                  {t('projections.empty', undefined, locale)}
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((p) => (
                <TableRow key={p.projection_id}>
                  <TableCell className="font-mono-gamja text-xs font-semibold">
                    {p.projection_id}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs text-[#595959]">
                    {formatProjectionSource(p.source)}
                  </TableCell>
                  <TableCell>
                    <div className="inline-flex items-center gap-1.5 font-mono-gamja text-xs text-[#161616]">
                      <FolderTree className="h-3.5 w-3.5 text-[#595959]" />
                      <span>{p.export_path}</span>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-6 w-6 text-[#595959] hover:text-[#161616]"
                        onClick={() => copyExportPath(p)}
                        aria-label={`${t('projections.copy_export', undefined, locale)} ${p.projection_id}`}
                      >
                        <Copy className="h-3 w-3" />
                      </Button>
                    </div>
                  </TableCell>
                  <TableCell>
                    <StatusPill
                      state={p.mode.kind === 'read_only' ? 'enabled' : 'active'}
                      label={
                        p.mode.kind === 'read_only'
                          ? 'ReadOnly'
                          : `COW (${p.mode.branch_id})`
                      }
                    />
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {byteText(p.copied_bytes)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-[#595959] hover:text-[#991b1b]"
                      onClick={() => void handleUnmount(p.projection_id)}
                      disabled={busy}
                      aria-label={`${t('projections.unmount', undefined, locale)} ${p.projection_id}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>{t('projections.unmount', undefined, locale)}</span>
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={visibleProjections.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="Projections pagination"
        />
      </Card>

      <Dialog open={mountOpen} onOpenChange={onMountOpenChange} modal={false}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('projections.dialog_title', undefined, locale)}</DialogTitle>
            <DialogDescription>
              {t('projections.dialog_desc', undefined, locale)}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleMount} className="space-y-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">
                {t('projections.id', undefined, locale)}
              </label>
              <Input
                value={projectionId}
                onChange={(e) => setProjectionId(e.target.value)}
                placeholder="proj-s3-lake"
                className="font-mono-gamja text-xs"
                required
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">
                  {sourceKind === 's3_bucket' ? 'Bucket' : 'Repository'}
                </label>
                <Input
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                  placeholder={sourceKind === 's3_bucket' ? 'ml-data' : 'team-a/app'}
                  className="font-mono-gamja text-xs"
                  required
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">
                  {sourceKind === 's3_bucket' ? 'Prefix' : 'Tag / Reference'}
                </label>
                <Input
                  value={prefixOrRef}
                  onChange={(e) => setPrefixOrRef(e.target.value)}
                  placeholder={sourceKind === 's3_bucket' ? 'parquet/' : 'latest'}
                  className="font-mono-gamja text-xs"
                  required={sourceKind === 'oci_repository_tag'}
                />
              </div>
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">
                {t('projections.export_path', undefined, locale)}
              </label>
              <Input
                value={exportPath}
                onChange={(e) => setExportPath(e.target.value)}
                placeholder="/s3/ml-data"
                className="font-mono-gamja text-xs"
                required
              />
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">
                {t('projections.mode', undefined, locale)}
              </label>
              <Select
                value={modeKind}
                onValueChange={(v) =>
                  setModeKind(v === 'cow_branch_overlay' ? 'cow_branch_overlay' : 'read_only')
                }
              >
                <SelectTrigger aria-label={t('projections.mode', undefined, locale)}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="read_only">
                    {t('projections.mode_ro', undefined, locale)}
                  </SelectItem>
                  <SelectItem value="cow_branch_overlay">
                    {t('projections.mode_cow', undefined, locale)}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            {modeKind === 'cow_branch_overlay' && (
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">
                  {t('projections.branch', undefined, locale)}
                </label>
                <Input
                  value={branchId}
                  onChange={(e) => setBranchId(e.target.value)}
                  placeholder="exp/mount-overlay"
                  className="font-mono-gamja text-xs"
                  required
                />
              </div>
            )}

            <DialogFooter>
              <Button type="button" variant="secondary" onClick={() => onMountOpenChange(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button
                type="submit"
                variant="primary"
                disabled={busy || !projectionId.trim() || !exportPath.trim() || !targetName.trim()}
              >
                {t('projections.mount_submit', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
