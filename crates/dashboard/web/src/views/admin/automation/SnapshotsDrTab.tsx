import * as React from 'react';
import { Plus } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import type { SnapshotSchedule } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { duration, number, utcTimestamp } from '@/lib/format';
import { ScheduleCreateSheet } from './ScheduleCreateSheet';

export interface SnapshotsDrTabProps {
  schedules: SnapshotSchedule[];
  oldestPinTtlSecs: number | null;
  csrfToken: string;
  onReload: () => Promise<void>;
}

export function SnapshotsDrTab({
  schedules,
  oldestPinTtlSecs,
  csrfToken,
  onReload,
}: SnapshotsDrTabProps) {
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(schedules, page, pageSize);

  return (
    <>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[#595959]">Snapshot Schedules</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
              {number(schedules.length)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[#595959]">Incremental Chain Mode</div>
            <div className="mt-1 font-mono-gamja text-sm font-semibold text-[#161616]">
              BLAKE3 Chunk Delta + PITR
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[#595959]">Oldest Snapshot Pin TTL</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
              {oldestPinTtlSecs != null ? duration(oldestPinTtlSecs) : '-'}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>Snapshot Schedules & Incremental DR</CardTitle>
          <Button size="sm" variant="primary" onClick={() => setSheetOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            <span>Add Schedule</span>
          </Button>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Schedule ID</TableHead>
                <TableHead>Dataset</TableHead>
                <TableHead>Cadence</TableHead>
                <TableHead>Retention</TableHead>
                <TableHead>Last Run</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-xs text-[#666666]">
                    No backup schedules configured.
                  </TableCell>
                </TableRow>
              ) : (
                paged.rows.map((s) => (
                  <TableRow key={s.schedule_id}>
                    <TableCell className="font-mono-gamja font-medium">
                      {s.schedule_id}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs">{s.dataset}</TableCell>
                    <TableCell className="font-mono-gamja tabular-nums text-xs">
                      Every {duration(s.interval_secs)}
                    </TableCell>
                    <TableCell className="font-mono-gamja tabular-nums text-xs">
                      Keep {number(s.keep_last)} / Max {duration(s.max_age_secs)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {utcTimestamp(s.last_run_ms)}
                    </TableCell>
                    <TableCell>
                      <StatusPill state={s.enabled ? 'enabled' : 'disabled'} />
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={schedules.length}
            page={paged.window.page}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            ariaLabel="Snapshot schedules pagination"
          />
        </div>
      </Card>

      <ScheduleCreateSheet
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        csrfToken={csrfToken}
        onSaved={onReload}
      />
    </>
  );
}
