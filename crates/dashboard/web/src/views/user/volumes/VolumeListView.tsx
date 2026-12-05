import * as React from 'react';
import { ChevronRight, Disc, RefreshCw, Search } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { byteText, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, UserVolume } from '@/lib/types';
import { StatusLabel } from '@/components/admin/StatusLabel';

export interface VolumeListViewProps {
  volumes: UserVolume[];
  locale: Locale;
  loading: boolean;
  onSelectVolumeId: (id: string) => void;
  onRefresh: () => void;
}

export function VolumeListView({
  volumes,
  locale,
  loading,
  onSelectVolumeId,
  onRefresh,
}: VolumeListViewProps) {
  const [filter, setFilter] = React.useState('');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);

  const filtered = volumes.filter((v) =>
    `${v.id ?? ''} ${v.pvc_name ?? ''} ${v.tier ?? ''} ${v.mount_state ?? ''}`
      .toLowerCase()
      .includes(filter.trim().toLowerCase()),
  );
  const paged = paginateSlice(filtered, page, pageSize);

  const mountedCount = volumes.filter((v) => {
    const state = (v.mount_state ?? '').toLowerCase();
    return state === 'mounted' || state === 'attached';
  }).length;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="text-2xs font-medium text-muted">CSI Volumes</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
              {number(volumes.length)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-2xs font-medium text-muted">Total Provisioned</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
              {byteText(volumes.reduce((acc, v) => acc + (v.capacity_bytes || 0), 0))}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-2xs font-medium text-muted">Mounted</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
              {number(mountedCount)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.volumes', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <Input
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value);
                  setPage(1);
                }}
                placeholder={t('filter.search', undefined, locale)}
                aria-label="Filter block volumes"
                className="pl-8 text-xs"
              />
            </div>
            <Button variant="secondary" size="sm" onClick={onRefresh} disabled={loading}>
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
                <TableCell colSpan={5} className="py-8 text-center text-xs text-muted">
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
                      className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-ink hover:underline"
                    >
                      <Disc className="h-3.5 w-3.5 text-muted" />
                      <span>{vol.pvc_name || vol.id}</span>
                      <ChevronRight className="h-3.5 w-3.5 text-muted" />
                    </button>
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {byteText(vol.capacity_bytes)}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs uppercase text-muted">
                    {vol.tier || '-'}
                  </TableCell>
                  <TableCell>
                    <StatusLabel state={(vol.mount_state ?? '').toLowerCase()} label={vol.mount_state || '-'} />
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs text-muted">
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
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="Block volumes pagination"
        />
      </Card>
    </div>
  );
}
