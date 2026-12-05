import { t } from '@/lib/i18n';
import { RowActions } from '@/components/shared/RowActions';
import * as React from 'react';
import { Search, Shrink, Split } from 'lucide-react';
import { VectorWorkbench } from '@/components/admin/VectorWorkbench';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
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
import { byteText, compact, number } from '@/lib/format';
import type { ClusterSnapshot, ConsoleAdminOp } from '@/lib/types';

interface TablesVectorTabProps {
  snapshot: ClusterSnapshot;
  csrfToken: string;
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function TablesVectorTab({
  snapshot,
  csrfToken,
  onOpenDetail,
  onTriggerAdminOp,
}: TablesVectorTabProps) {
  const [tableQuery, setTableQuery] = React.useState('');
  const [tablePage, setTablePage] = React.useState(1);
  const [tablePageSize, setTablePageSize] = React.useState(5);

  const filteredTables = React.useMemo(() => {
    const q = tableQuery.trim().toLowerCase();
    return snapshot.tables.filter((tbl) => !q || (tbl.name ?? '').toLowerCase().includes(q));
  }, [snapshot.tables, tableQuery]);
  const pagedTables = paginateSlice(filteredTables, tablePage, tablePageSize);
  const tm = snapshot.table_telemetry;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted">Tables</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {number(snapshot.tables.length)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted">Vector Segments</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {number(tm?.vector_segments)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted">Recall R@10</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {tm?.vector_recall_ratio != null
                ? `${number(tm.vector_recall_ratio * 100, 1)}%`
                : '-'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted">CDC Pending</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {compact(tm?.cdc_events_pending)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>Tables Inventory</CardTitle>
          <div className="relative w-56">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-subtle" />
            <Input
              value={tableQuery}
              onChange={(e) => {
                setTableQuery(e.target.value);
                setTablePage(1);
              }}
              placeholder="Search tables..."
              className="pl-8"
              aria-label="Search tables"
            />
          </div>
        </CardHeader>

        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Table</TableHead>
                <TableHead>Primary Key</TableHead>
                <TableHead>Partitions</TableHead>
                <TableHead>Indexes (Vec/GSI)</TableHead>
                <TableHead>Items / Size</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedTables.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-xs text-subtle">
                    No tables registered.
                  </TableCell>
                </TableRow>
              ) : (
                pagedTables.rows.map((tbl) => (
                  <TableRow
                    key={tbl.table_id}
                    className="cursor-pointer"
                    onClick={() => onOpenDetail({ kind: 'table', table: tbl })}
                  >
                    <TableCell className="font-code font-semibold">{tbl.name}</TableCell>
                    <TableCell className="font-code text-xs">
                      {tbl.partition_key.name} ({tbl.partition_key.kind})
                      {tbl.sort_key ? ` / ${tbl.sort_key.name}` : ''}
                    </TableCell>
                    <TableCell className="tabular-nums">
                      {number(tbl.partition_count)} (e{number(tbl.directory_epoch)})
                    </TableCell>
                    <TableCell className="tabular-nums text-xs">
                      {tbl.vector_indexes.length} vec · {tbl.gsi_count} gsi · {tbl.payload_indexes.length} payload
                    </TableCell>
                    <TableCell className="tabular-nums text-xs">
                      {compact(tbl.metrics.item_count)} / {byteText(tbl.metrics.total_bytes)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div
                        className="inline-flex items-center gap-1.5"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <RowActions
                          rowLabel={tbl.name}
                          menu={[
                            {
                              label: t('op.split'),
                              icon: Split,
                              onClick: () =>
                                onTriggerAdminOp({
                                  action: 'table_split_partition',
                                  table: tbl.name,
                                  partition_id: tbl.partitions[0]?.partition_id ?? 1,
                                  expected_epoch: tbl.directory_epoch,
                                }),
                            },
                            ...(tbl.vector_indexes.length > 0
                              ? [
                                  {
                                    label: t('op.compact'),
                                    icon: Shrink,
                                    onClick: () =>
                                      onTriggerAdminOp({
                                        action: 'table_compact_vectors',
                                        table: tbl.name,
                                        index_name: tbl.vector_indexes[0].name,
                                      }),
                                  },
                                ]
                              : []),
                          ]}
                        />
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={filteredTables.length}
            page={pagedTables.window.page}
            pageSize={tablePageSize}
            onPageChange={setTablePage}
            onPageSizeChange={setTablePageSize}
            ariaLabel="Tables pagination"
          />
        </div>
      </Card>

      <VectorWorkbench tables={snapshot.tables} csrfToken={csrfToken} />
    </div>
  );
}
