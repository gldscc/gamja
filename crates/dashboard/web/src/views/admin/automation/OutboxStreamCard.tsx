import * as React from 'react';
import { Radio } from 'lucide-react';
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
import { utcTimestamp } from '@/lib/format';
import type { OutboxEventRecord } from '@/lib/types';

export interface OutboxStreamCardProps {
  events: OutboxEventRecord[];
  streaming: boolean;
  onToggleStreaming: () => void;
}

export function OutboxStreamCard({
  events,
  streaming,
  onToggleStreaming,
}: OutboxStreamCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(events, page, pageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle>Live CloudEvents Outbox Stream</CardTitle>
        <Button
          size="sm"
          variant={streaming ? 'primary' : 'secondary'}
          onClick={onToggleStreaming}
        >
          <Radio className="h-3.5 w-3.5" />
          <span>{streaming ? 'SSE Live' : 'SSE Paused'}</span>
        </Button>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Seq</TableHead>
              <TableHead>Timestamp</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>Subject</TableHead>
              <TableHead>Severity</TableHead>
              <TableHead>Summary</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                  No outbox events recorded yet.
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((rec) => {
                const ev = rec.event ?? rec;
                const ts = ev.time_ms ?? rec.created_at_ms;
                const summary =
                  typeof ev.data?.summary === 'string'
                    ? ev.data.summary
                    : ev.source || '-';
                return (
                  <TableRow key={rec.seq}>
                    <TableCell className="font-mono-gamja tabular-nums">#{rec.seq}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {utcTimestamp(ts)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {ev.type || ev.event_type || '-'}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {ev.subject || '-'}
                    </TableCell>
                    <TableCell>
                      <StatusPill state={ev.severity || 'info'} />
                    </TableCell>
                    <TableCell className="max-w-xs truncate text-xs text-[#595959]">
                      {summary}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={events.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="CloudEvents outbox pagination"
        />
      </div>
    </Card>
  );
}
