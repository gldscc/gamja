import * as React from 'react';
import { ChevronRight, Database, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { useToast } from '@/components/shared/notifications';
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
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError, deleteUserTable } from '@/lib/api';
import { byteText, compact } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, TableOverviewView } from '@/lib/types';

export interface TableListCardProps {
  tables: TableOverviewView[];
  loading: boolean;
  loadError: Error | null;
  loadedAt: number | null;
  locale: Locale;
  csrfToken: string;
  selectedTableName: string | null;
  onSelectTableName: (name: string | null) => void;
  onOpenCreate: () => void;
  onRefresh: () => Promise<void>;
}

export function TableListCard({
  tables,
  loading,
  loadError,
  loadedAt,
  locale,
  csrfToken,
  selectedTableName,
  onSelectTableName,
  onOpenCreate,
  onRefresh,
}: TableListCardProps) {
  const { toast } = useToast();
  const [filter, setFilter] = React.useState('');
  const [tablePage, setTablePage] = React.useState(1);
  const [tablePageSize, setTablePageSize] = React.useState(10);
  const [deleteTableTarget, setDeleteTableTarget] = React.useState<TableOverviewView | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function handleDeleteTable() {
    if (!deleteTableTarget || busy) return;
    setBusy(true);
    try {
      await deleteUserTable(deleteTableTarget.name, csrfToken);
      toast(`Deleted table ${deleteTableTarget.name}.`, 'success');
      if (selectedTableName === deleteTableTarget.name) {
        onSelectTableName(null);
      }
      setDeleteTableTarget(null);
      await onRefresh();
    } catch (err) {
      toast(
        err instanceof ApiError ? `Delete failed (${err.status}).` : 'Failed to delete table.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  const filtered = tables.filter((tbl) =>
    (tbl.name ?? '').toLowerCase().includes(filter.trim().toLowerCase()),
  );
  const paged = paginateSlice(filtered, tablePage, tablePageSize);

  return (
    <>
      {tables.length > 0 && loadError && (
        <StaleNotice
          error={loadError}
          subject="Tables"
          updatedAt={loadedAt}
          onRetry={() => void onRefresh()}
          retrying={loading}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.tables', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <Input
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value);
                  setTablePage(1);
                }}
                placeholder={t('filter.search', undefined, locale)}
                aria-label="Filter tables"
                className="pl-8 text-xs"
              />
            </div>
            <Button variant="primary" size="sm" onClick={onOpenCreate}>
              <Plus className="h-3.5 w-3.5" />
              <span>New table</span>
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void onRefresh()} disabled={loading}>
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t('nav.refresh', undefined, locale)}</span>
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Table</TableHead>
              <TableHead>Primary Key</TableHead>
              <TableHead>Vector / Sparse / MV</TableHead>
              <TableHead>Items / Size</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableStateRow
                colSpan={5}
                subject="Tables"
                loading={loading}
                error={tables.length === 0 ? loadError : null}
                emptyMessage="No tables found in this scope."
                onRetry={() => void onRefresh()}
              />
            ) : (
              paged.rows.map((tbl) => (
                <TableRow key={tbl.name}>
                  <TableCell>
                    <button
                      type="button"
                      onClick={() => onSelectTableName(tbl.name)}
                      className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-ink hover:underline"
                    >
                      <Database className="h-3.5 w-3.5 text-muted" />
                      <span>{tbl.name}</span>
                      <ChevronRight className="h-3.5 w-3.5 text-muted" />
                    </button>
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {tbl.partition_key.name} ({tbl.partition_key.kind})
                    {tbl.sort_key ? ` / ${tbl.sort_key.name} (${tbl.sort_key.kind})` : ''}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums text-muted">
                    {tbl.vector_indexes.length} dense · {tbl.sparse_indexes.length} sparse ·{' '}
                    {tbl.multi_vector_indexes.length} mv
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {compact(tbl.metrics.item_count)} / {byteText(tbl.metrics.total_bytes)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7 text-muted hover:text-danger-strong"
                      onClick={() => setDeleteTableTarget(tbl)}
                      aria-label={`Delete table ${tbl.name}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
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
          pageSize={tablePageSize}
          onPageChange={setTablePage}
          onPageSizeChange={setTablePageSize}
          ariaLabel="User tables pagination"
        />
      </Card>

      <AlertDialog
        open={Boolean(deleteTableTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTableTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete table</AlertDialogTitle>
            <AlertDialogDescription>
              Permanently delete table {deleteTableTarget?.name}?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteTable()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
