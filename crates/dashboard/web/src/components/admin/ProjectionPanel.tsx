import * as React from 'react';
import { Copy, Layers, Trash2 } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { formatProjectionSource } from '@/components/shared/ProjectionMountSection';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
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
import { ApiError, deleteAdminProjection, listAdminProjections } from '@/lib/api';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ProjectionRef } from '@/lib/types';

export interface ProjectionPanelProps {
  csrfToken: string;
  refreshSignal?: number;
}

export function ProjectionPanel({
  csrfToken,
  refreshSignal = 0,
}: ProjectionPanelProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [projections, setProjections] = React.useState<ProjectionRef[]>([]);
  const [kindFilter, setKindFilter] = React.useState<'all' | 's3_bucket' | 'oci_repository_tag'>('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const [busy, setBusy] = React.useState(false);
  const projectionsReq = useLatestRequest();

  const loadProjections = React.useCallback(async () => {
    await projectionsReq.run(
      () => Promise.resolve(listAdminProjections()),
      (list) => setProjections(Array.isArray(list) ? list : []),
      () => setProjections([]),
    );
  }, [projectionsReq]);

  React.useEffect(() => {
    void loadProjections();
  }, [loadProjections, refreshSignal]);

  const filtered = React.useMemo(
    () => projections.filter((p) => kindFilter === 'all' || p.source.kind === kindFilter),
    [projections, kindFilter],
  );
  const paged = paginateSlice(filtered, page, pageSize);

  async function handleUnmount(id: string) {
    if (busy) return;
    setBusy(true);
    try {
      await deleteAdminProjection(id, csrfToken);
      toast(`Unmounted ${id}`, 'success');
      await loadProjections();
    } catch (err) {
      toast(err instanceof ApiError ? `Unmount failed (${err.status})` : 'Unmount failed', 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle className="flex items-center gap-2">
          <Layers className="h-4 w-4 text-[#595959]" />
          <span>{t('projections.title')}</span>
        </CardTitle>
        <Select
          value={kindFilter}
          onValueChange={(v) => {
            setKindFilter(v as 'all' | 's3_bucket' | 'oci_repository_tag');
            setPage(1);
          }}
        >
          <SelectTrigger size="sm" className="w-[160px]" aria-label="Projection source filter">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Sources</SelectItem>
            <SelectItem value="s3_bucket">S3 Buckets</SelectItem>
            <SelectItem value="oci_repository_tag">OCI Registry</SelectItem>
          </SelectContent>
        </Select>
      </CardHeader>

      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('projections.id')}</TableHead>
              <TableHead>{t('projections.source')}</TableHead>
              <TableHead>{t('projections.export_path')}</TableHead>
              <TableHead>{t('projections.mode')}</TableHead>
              <TableHead>Owner</TableHead>
              <TableHead>{t('projections.copied_bytes')}</TableHead>
              <TableHead className="text-right">Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="py-6 text-center text-xs text-[#666666]">
                  {t('projections.empty')}
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((p) => (
                <TableRow key={p.projection_id}>
                  <TableCell className="font-mono-gamja font-semibold">{p.projection_id}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {formatProjectionSource(p.source)}
                  </TableCell>
                  <TableCell>
                    <div className="inline-flex items-center gap-1.5 font-mono-gamja text-xs">
                      <span>{p.export_path}</span>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-6 w-6 text-[#595959] hover:text-[#161616]"
                        onClick={() =>
                          void copy(p.export_path, {
                            onSuccess: () => toast(`Copied ${p.export_path}`),
                          })
                        }
                        aria-label={`Copy export path ${p.projection_id}`}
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
                  <TableCell className="font-mono-gamja text-xs text-[#595959]">
                    {p.rbac.owner_principal}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {byteText(p.copied_bytes)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-[#595959] hover:text-[#991b1b]"
                      onClick={() => void handleUnmount(p.projection_id)}
                      disabled={busy}
                      aria-label={`Unmount ${p.projection_id}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>{t('projections.unmount')}</span>
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="Admin projections pagination"
        />
      </div>
    </Card>
  );
}
