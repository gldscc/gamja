import * as React from 'react';
import { RotateCcw } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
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
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { WormLockRecord } from '@/lib/types';

export interface WormLocksTableCardProps {
  locks: readonly WormLockRecord[];
  onRequestRestore: (lock: WormLockRecord) => void;
}

export function WormLocksTableCard({ locks, onRequestRestore }: WormLocksTableCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(locks, page, pageSize);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('shield.worm_title')}</CardTitle>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Lock ID</TableHead>
              <TableHead>Scope</TableHead>
              <TableHead>Snapshot / Gen</TableHead>
              <TableHead>Principal</TableHead>
              <TableHead>Retain Until</TableHead>
              <TableHead className="text-right">Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={6} message={t('shield.worm_empty')} />
            ) : (
              paged.rows.map((lock) => (
                <TableRow key={lock.lock_id}>
                  <TableCell className="font-mono-gamja font-medium">{lock.lock_id}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">{lock.scope}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {lock.snapshot_id} (gen {lock.base_generation})
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs">{lock.principal_id}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {utcTimestamp(lock.retain_until_ms)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => onRequestRestore(lock)}
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      <span>{t('shield.restore')}</span>
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={locks.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="WORM snapshots pagination"
        />
      </div>
    </Card>
  );
}
