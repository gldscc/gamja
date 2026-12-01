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

export interface UserWebhookDlqCardProps {
  dlq: HookDlqEntry[];
  busyDlqId: string | null;
  replayingAll: boolean;
  onReplayOne: (entryId: string) => void;
  onReplayAll: () => void;
}

export function UserWebhookDlqCard({
  dlq,
  busyDlqId,
  replayingAll,
  onReplayOne,
  onReplayAll,
}: UserWebhookDlqCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const pagedDlq = paginateSlice(dlq, page, pageSize);

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <CardTitle>Dead-Letter Queue</CardTitle>
        <Button
          variant="primary"
          size="sm"
          disabled={dlq.length === 0 || replayingAll}
          onClick={onReplayAll}
        >
          <RotateCcw className="h-3.5 w-3.5" />
          <span>{replayingAll ? 'Replaying All...' : 'Replay All'}</span>
        </Button>
      </CardHeader>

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
          {pagedDlq.rows.length === 0 ? (
            <TableEmptyRow
              colSpan={6}
              message="Dead-letter queue is empty."
              className="py-8 text-[#595959]"
            />
          ) : (
            pagedDlq.rows.map((entry) => (
              <TableRow key={entry.entry_id}>
                <TableCell className="font-mono-gamja text-xs">{entry.entry_id}</TableCell>
                <TableCell className="font-mono-gamja text-xs">{entry.hook_id}</TableCell>
                <TableCell className="font-mono-gamja text-xs">
                  {entry.event?.type || entry.event?.event_type || '-'}
                </TableCell>
                <TableCell className="font-mono-gamja text-xs tabular-nums">
                  {number(entry.attempts)}
                </TableCell>
                <TableCell className="max-w-xs truncate text-xs text-[#991b1b]">
                  {entry.last_error || '-'}
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busyDlqId === entry.entry_id || replayingAll}
                    onClick={() => onReplayOne(entry.entry_id)}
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
        page={pagedDlq.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel="User webhook DLQ pagination"
      />
    </Card>
  );
}
