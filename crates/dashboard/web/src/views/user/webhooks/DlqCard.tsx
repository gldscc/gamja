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
import { number } from '@/lib/format';
import type { HookDlqEntry } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface DlqCardProps {
  dlq: HookDlqEntry[];
  busyDlqId: string | null;
  replayingAll: boolean;
  onReplayOne: (entryId: string) => void;
  onReplayAll: () => void;
}

export function DlqCard({
  dlq,
  busyDlqId,
  replayingAll,
  onReplayOne,
  onReplayAll,
}: DlqCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const pagedDlq = paginateSlice(dlq, page, pageSize);

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <CardTitle>{t('webhooks.dlq_title')}</CardTitle>
        <Button
          variant="primary"
          size="sm"
          disabled={dlq.length === 0 || replayingAll}
          onClick={onReplayAll}
          icon={RotateCcw}
        >
          {replayingAll ? t('webhooks.replaying_all') : t('webhooks.replay_all')}
        </Button>
      </CardHeader>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('webhooks.col_entry_id')}</TableHead>
            <TableHead>{t('webhooks.col_hook_id')}</TableHead>
            <TableHead>{t('webhooks.col_event_type')}</TableHead>
            <TableHead>{t('webhooks.col_attempts')}</TableHead>
            <TableHead>{t('webhooks.col_last_error')}</TableHead>
            <TableHead className="text-right">{t('common.action')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pagedDlq.rows.length === 0 ? (
            <TableEmptyRow
              colSpan={6}
              message={t('empty.dlq')}
            />
          ) : (
            pagedDlq.rows.map((entry) => (
              <TableRow key={entry.entry_id}>
                <TableCell className="font-code text-xs">{entry.entry_id}</TableCell>
                <TableCell className="font-code text-xs">{entry.hook_id}</TableCell>
                <TableCell className="font-code text-xs">
                  {entry.event?.type || entry.event?.event_type || '-'}
                </TableCell>
                <TableCell className="text-xs tabular-nums">
                  {number(entry.attempts)}
                </TableCell>
                <TableCell className="max-w-xs truncate text-xs text-danger-strong">
                  {entry.last_error || '-'}
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busyDlqId === entry.entry_id || replayingAll}
                    onClick={() => onReplayOne(entry.entry_id)}
                   icon={RotateCcw}>
                    {t('webhooks.replay')}
                  </Button>
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>

      <PaginationBar
        total={dlq.length}
        page={pagedDlq.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel={t('webhooks.dlq_pagination')}
      />
    </Card>
  );
}
