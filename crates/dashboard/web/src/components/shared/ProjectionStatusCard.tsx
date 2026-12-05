import { Copy, FolderTree, Layers, Trash2 } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, ProjectionRef, UserEndpointsResponse } from '@/lib/types';
import { formatProjectionSource } from './useProjectionMount';

export interface ProjectionStatusCardProps {
  locale: Locale;
  projections: ProjectionRef[];
  endpoints: UserEndpointsResponse | null;
  page: number;
  pageSize: number;
  busy: boolean;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
  onCopyExportPath: (projection: ProjectionRef) => void;
  onUnmount: (projectionId: string) => void;
}

export function ProjectionStatusCard({
  locale,
  projections,
  endpoints,
  page,
  pageSize,
  busy,
  onPageChange,
  onPageSizeChange,
  onCopyExportPath,
  onUnmount,
}: ProjectionStatusCardProps) {
  const paged = paginateSlice(projections, page, pageSize);

  return (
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
                      onClick={() => onCopyExportPath(p)}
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
                      p.mode.kind === 'read_only' ? 'ReadOnly' : `COW (${p.mode.branch_id})`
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
                    onClick={() => onUnmount(p.projection_id)}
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
        total={projections.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        ariaLabel="Projections pagination"
      />
    </Card>
  );
}
