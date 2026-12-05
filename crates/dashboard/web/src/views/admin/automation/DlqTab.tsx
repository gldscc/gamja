import { t } from '@/lib/i18n';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import * as React from 'react';
import { RotateCcw } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/notifications';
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
import { ApiError, replayHookDlq } from '@/lib/api';
import { number } from '@/lib/format';
import type { HookDlqEntry } from '@/lib/types';

export interface DlqTabProps {
  dlq: HookDlqEntry[];
  csrfToken: string;
  onReload: () => Promise<void>;
}

export function DlqTab({ dlq, csrfToken, onReload }: DlqTabProps) {
  const { toast } = useToast();
  const [busyDlqId, setBusyDlqId] = React.useState<string | null>(null);
  const [replayingAll, setReplayingAll] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);

  async function handleReplayOne(entryId: string) {
    setBusyDlqId(entryId);
    try {
      await replayHookDlq(entryId, csrfToken);
      toast(t('dlq.toast_replayed', { id: entryId }), 'success');
      await onReload();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('dlq.toast_replay_failed_status', { status: err.status })
          : t('dlq.toast_replay_failed'),
        'error',
      );
    } finally {
      setBusyDlqId(null);
    }
  }

  async function handleReplayAll() {
    if (dlq.length === 0) return;
    setReplayingAll(true);
    let succeeded = 0;
    let failed = 0;
    for (const entry of dlq) {
      try {
        await replayHookDlq(entry.entry_id, csrfToken);
        succeeded++;
      } catch {
        failed++;
      }
    }
    toast(
      t('dlq.toast_replay_all', { succeeded, failed }),
      failed > 0 ? 'warning' : 'success',
    );
    await onReload();
    setReplayingAll(false);
  }

  const paged = paginateSlice(dlq, page, pageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle>{t('dlq.title')}</CardTitle>
        <Button
          size="sm"
          variant="primary"
          disabled={dlq.length === 0 || replayingAll}
          onClick={() => void handleReplayAll()}
          icon={RotateCcw}
        >
          {replayingAll ? t('dlq.replaying_all') : t('dlq.replay_all')}
        </Button>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('dlq.col_entry_id')}</TableHead>
              <TableHead>{t('hooks.hook_id')}</TableHead>
              <TableHead>{t('dlq.col_event_type')}</TableHead>
              <TableHead>{t('dlq.col_attempts')}</TableHead>
              <TableHead>{t('dlq.col_last_error')}</TableHead>
              <TableHead className="text-right">{t('common.action')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={6} message={t('empty.dlq')} />
            ) : (
              paged.rows.map((entry) => (
                <TableRow key={entry.entry_id}>
                  <TableCell className="font-code text-xs">{entry.entry_id}</TableCell>
                  <TableCell className="font-code text-xs">{entry.hook_id}</TableCell>
                  <TableCell className="font-code text-xs">
                    {entry.event?.type || entry.event?.event_type || '-'}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {number(entry.attempts)}
                  </TableCell>
                  <TableCell className="max-w-xs truncate text-xs text-danger-strong">
                    {entry.last_error || '-'}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busyDlqId === entry.entry_id || replayingAll}
                      onClick={() => void handleReplayOne(entry.entry_id)}
                     icon={RotateCcw}>
                      {t('ops.hooks.replay')}
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={dlq.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('dlq.pagination')}
        />
      </div>
    </Card>
  );
}
