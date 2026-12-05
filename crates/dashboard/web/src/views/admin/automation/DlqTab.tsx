import * as React from 'react';
import { RotateCcw } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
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
      toast(`Replayed DLQ entry ${entryId}`, 'success');
      await onReload();
    } catch (err) {
      toast(err instanceof ApiError ? `Replay failed (${err.status})` : 'Replay failed', 'error');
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
      `Replay All finished: ${succeeded} succeeded, ${failed} failed`,
      failed > 0 ? 'warning' : 'success',
    );
    await onReload();
    setReplayingAll(false);
  }

  const paged = paginateSlice(dlq, page, pageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle>Dead-Letter Deliveries</CardTitle>
        <Button
          size="sm"
          variant="primary"
          disabled={dlq.length === 0 || replayingAll}
          onClick={() => void handleReplayAll()}
        >
          <RotateCcw className="h-3.5 w-3.5" />
          <span>{replayingAll ? 'Replaying All...' : 'Replay All'}</span>
        </Button>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Entry ID</TableHead>
              <TableHead>Hook ID</TableHead>
              <TableHead>Event Type</TableHead>
              <TableHead>Attempts</TableHead>
              <TableHead>Last Error</TableHead>
              <TableHead className="text-right">Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className="py-8 text-center text-xs text-subtle">
                  Dead-letter queue is empty.
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((entry) => (
                <TableRow key={entry.entry_id}>
                  <TableCell className="font-mono-gamja text-xs">{entry.entry_id}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">{entry.hook_id}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {entry.event?.type || entry.event?.event_type || '-'}
                  </TableCell>
                  <TableCell className="font-mono-gamja tabular-nums">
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
                    >
                      Replay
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
          ariaLabel="DLQ pagination"
        />
      </div>
    </Card>
  );
}
