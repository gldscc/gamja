import * as React from 'react';
import { Play, Plus, Radio, RotateCcw, Trash2 } from 'lucide-react';
import { HookCreateSheet } from '@/components/admin/HookCreateSheet';
import { StatusPill } from '@/components/admin/StatusPill';
import { loadBackupSchedules, saveBackupSchedule } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps, SnapshotSchedule } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  ApiError,
  deleteHook,
  getHookDlq,
  getHooks,
  getOutboxEvents,
  replayHookDlq,
  subscribeOutboxStream,
  testHook,
  upsertHook,
} from '@/lib/api';
import { duration, number, utcTimestamp } from '@/lib/format';
import type { HookConfig, HookDlqEntry, OutboxEventRecord } from '@/lib/types';

export function AutomationView({
  snapshot,
  csrfToken,
}: AdminViewsSharedProps) {
  const { toast } = useToast();
  const [tab, setTab] = React.useState<'hooks' | 'dlq' | 'dr'>('hooks');

  const [hooks, setHooks] = React.useState<HookConfig[]>([]);
  const [dlq, setDlq] = React.useState<HookDlqEntry[]>([]);
  const [events, setEvents] = React.useState<OutboxEventRecord[]>([]);
  const [schedules, setSchedules] = React.useState<SnapshotSchedule[]>([]);

  const [hookSheetOpen, setHookSheetOpen] = React.useState(false);
  const [streaming, setStreaming] = React.useState(true);
  const [busyHookId, setBusyHookId] = React.useState<string | null>(null);
  const [busyDlqId, setBusyDlqId] = React.useState<string | null>(null);
  const [replayingAll, setReplayingAll] = React.useState(false);

  const [hookPage, setHookPage] = React.useState(1);
  const [hookPageSize, setHookPageSize] = React.useState(5);
  const [eventPage, setEventPage] = React.useState(1);
  const [eventPageSize, setEventPageSize] = React.useState(5);
  const [dlqPage, setDlqPage] = React.useState(1);
  const [dlqPageSize, setDlqPageSize] = React.useState(5);
  const [schedPage, setSchedPage] = React.useState(1);
  const [schedPageSize, setSchedPageSize] = React.useState(5);

  const [schedSheetOpen, setSchedSheetOpen] = React.useState(false);
  const [schedId, setSchedId] = React.useState('');
  const [schedDataset, setSchedDataset] = React.useState('');
  const [schedIntervalSecs, setSchedIntervalSecs] = React.useState('3600');
  const [schedKeepLast, setSchedKeepLast] = React.useState('24');
  const [schedMaxAgeSecs, setSchedMaxAgeSecs] = React.useState('604800');
  const [schedBusy, setSchedBusy] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    const [hooksRes, dlqRes, outboxRes, schedRes] = await Promise.allSettled([
      getHooks(),
      getHookDlq(),
      getOutboxEvents({ since_seq: 0, limit: 100 }),
      loadBackupSchedules(),
    ]);
    if (hooksRes.status === 'fulfilled') setHooks(hooksRes.value.hooks ?? []);
    if (dlqRes.status === 'fulfilled') setDlq(dlqRes.value.entries ?? []);
    if (outboxRes.status === 'fulfilled') {
      setEvents([...(outboxRes.value.events ?? [])].reverse());
    }
    if (schedRes.status === 'fulfilled') setSchedules(schedRes.value);
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll, snapshot.captured_at_ms]);

  React.useEffect(() => {
    if (!streaming) return;
    const maxSeq = events.reduce((acc, ev) => Math.max(acc, ev.seq || 0), 0);
    const src = subscribeOutboxStream(
      maxSeq,
      (rec) => {
        setEvents((prev) => {
          if (prev.some((p) => p.seq === rec.seq)) return prev;
          return [rec, ...prev].slice(0, 200);
        });
      },
      () => {
        // Keep silent on transient reconnects; user can toggle stream.
      },
    );
    return () => {
      src?.close();
    };
  }, [streaming]);

  async function handleToggleHook(hook: HookConfig, nextEnabled: boolean) {
    setBusyHookId(hook.id);
    try {
      await upsertHook(
        {
          id: hook.id,
          name: hook.name,
          preset: hook.preset,
          url: hook.url,
          enabled: nextEnabled,
          dedup_window_secs: hook.dedup_window_secs,
          filter: hook.filter,
        },
        csrfToken,
      );
      setHooks((prev) =>
        prev.map((h) => (h.id === hook.id ? { ...h, enabled: nextEnabled } : h)),
      );
      toast(`${nextEnabled ? 'Enabled' : 'Disabled'} ${hook.name}`, 'success');
    } catch (err) {
      toast(err instanceof ApiError ? `Toggle failed (${err.status})` : 'Toggle failed', 'error');
    } finally {
      setBusyHookId(null);
    }
  }

  async function handleTestHook(hook: HookConfig) {
    setBusyHookId(hook.id);
    try {
      const res = await testHook({ hook_id: hook.id }, csrfToken);
      toast(res.ok ? `Delivered test event to ${hook.name}` : `Test delivery queued/failed for ${hook.name}`, res.ok ? 'success' : 'warning');
      await loadAll();
    } catch (err) {
      toast(err instanceof ApiError ? `Test failed (${err.status})` : 'Test failed', 'error');
    } finally {
      setBusyHookId(null);
    }
  }

  async function handleDeleteHook(hook: HookConfig) {
    setBusyHookId(hook.id);
    try {
      await deleteHook(hook.id, csrfToken);
      toast(`Deleted hook ${hook.name}`, 'success');
      await loadAll();
    } catch (err) {
      toast(err instanceof ApiError ? `Delete failed (${err.status})` : 'Delete failed', 'error');
    } finally {
      setBusyHookId(null);
    }
  }

  async function handleReplayOne(entryId: string) {
    setBusyDlqId(entryId);
    try {
      await replayHookDlq(entryId, csrfToken);
      toast(`Replayed DLQ entry ${entryId}`, 'success');
      await loadAll();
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
    await loadAll();
    setReplayingAll(false);
  }

  async function handleCreateSchedule(e: React.FormEvent) {
    e.preventDefault();
    if (!schedId.trim() || !schedDataset.trim()) return;
    setSchedBusy(true);
    try {
      await saveBackupSchedule(
        {
          schedule_id: schedId.trim(),
          dataset: schedDataset.trim(),
          interval_secs: Math.max(60, Number(schedIntervalSecs) || 3600),
          keep_last: Math.max(1, Number(schedKeepLast) || 24),
          max_age_secs: Math.max(60, Number(schedMaxAgeSecs) || 604800),
          enabled: true,
        },
        csrfToken,
      );
      toast(`Saved schedule ${schedId.trim()}`, 'success');
      setSchedSheetOpen(false);
      setSchedId('');
      setSchedDataset('');
      await loadAll();
    } catch (err) {
      toast(err instanceof ApiError ? `Save failed (${err.status})` : 'Failed to save schedule', 'error');
    } finally {
      setSchedBusy(false);
    }
  }

  const pagedHooks = paginateSlice(hooks, hookPage, hookPageSize);
  const pagedEvents = paginateSlice(events, eventPage, eventPageSize);
  const pagedDlq = paginateSlice(dlq, dlqPage, dlqPageSize);
  const pagedSchedules = paginateSlice(schedules, schedPage, schedPageSize);

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v as 'hooks' | 'dlq' | 'dr')}>
      <TabsList>
        <TabsTrigger value="hooks">Hooks</TabsTrigger>
        <TabsTrigger value="dlq">DLQ</TabsTrigger>
        <TabsTrigger value="dr">Snapshots & DR</TabsTrigger>
      </TabsList>

      <TabsContent value="hooks" className="space-y-4">
        <Card>
          <CardHeader className="flex-wrap">
            <CardTitle>Alert & Event Hooks</CardTitle>
            <Button size="sm" variant="primary" onClick={() => setHookSheetOpen(true)}>
              <Plus className="h-3.5 w-3.5" />
              <span>Add hook</span>
            </Button>
          </CardHeader>
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Preset</TableHead>
                  <TableHead>URL</TableHead>
                  <TableHead>Min Severity</TableHead>
                  <TableHead>Enabled</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedHooks.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                      No hooks configured.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedHooks.rows.map((h) => (
                    <TableRow key={h.id}>
                      <TableCell>
                        <div className="font-medium text-[#161616]">{h.name}</div>
                        <div className="font-mono-gamja text-[11px] text-[#595959]">{h.id}</div>
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs">{h.preset}</TableCell>
                      <TableCell className="max-w-xs truncate font-mono-gamja text-xs">
                        {h.url}
                      </TableCell>
                      <TableCell>
                        <StatusPill state={h.filter?.min_severity || 'info'} />
                      </TableCell>
                      <TableCell>
                        <Switch
                          checked={h.enabled}
                          disabled={busyHookId === h.id}
                          onCheckedChange={(checked) => void handleToggleHook(h, checked)}
                          aria-label={`Toggle ${h.name}`}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={busyHookId === h.id}
                            onClick={() => void handleTestHook(h)}
                          >
                            <Play className="h-3 w-3" />
                            <span>Test</span>
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyHookId === h.id}
                            onClick={() => void handleDeleteHook(h)}
                            aria-label={`Delete ${h.name}`}
                          >
                            <Trash2 className="h-3 w-3" />
                            <span>Delete</span>
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={hooks.length}
              page={pagedHooks.window.page}
              pageSize={hookPageSize}
              onPageChange={setHookPage}
              onPageSizeChange={setHookPageSize}
              ariaLabel="Hooks pagination"
            />
          </div>
        </Card>

        <Card>
          <CardHeader className="flex-wrap">
            <CardTitle>Live CloudEvents Outbox Stream</CardTitle>
            <Button
              size="sm"
              variant={streaming ? 'primary' : 'secondary'}
              onClick={() => setStreaming((prev) => !prev)}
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
                {pagedEvents.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                      No outbox events recorded yet.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedEvents.rows.map((rec) => {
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
              page={pagedEvents.window.page}
              pageSize={eventPageSize}
              onPageChange={setEventPage}
              onPageSizeChange={setEventPageSize}
              ariaLabel="CloudEvents outbox pagination"
            />
          </div>
        </Card>

        <HookCreateSheet
          open={hookSheetOpen}
          onOpenChange={setHookSheetOpen}
          csrfToken={csrfToken}
          onSaved={() => void loadAll()}
        />
      </TabsContent>

      <TabsContent value="dlq" className="space-y-4">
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
                {pagedDlq.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-xs text-[#666666]">
                      Dead-letter queue is empty.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedDlq.rows.map((entry) => (
                    <TableRow key={entry.entry_id}>
                      <TableCell className="font-mono-gamja text-xs">{entry.entry_id}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">{entry.hook_id}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {entry.event?.type || entry.event?.event_type || '-'}
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {number(entry.attempts)}
                      </TableCell>
                      <TableCell className="max-w-xs truncate text-xs text-[#991b1b]">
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
              page={pagedDlq.window.page}
              pageSize={dlqPageSize}
              onPageChange={setDlqPage}
              onPageSizeChange={setDlqPageSize}
              ariaLabel="DLQ pagination"
            />
          </div>
        </Card>
      </TabsContent>

      <TabsContent value="dr" className="space-y-4">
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
                {snapshot.agents[0] ? duration(snapshot.agents[0].snapshot_pin_ttl_secs) : '-'}
              </div>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader className="flex-wrap">
            <CardTitle>Snapshot Schedules & Incremental DR</CardTitle>
            <Button size="sm" variant="primary" onClick={() => setSchedSheetOpen(true)}>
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
                {pagedSchedules.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-xs text-[#666666]">
                      No backup schedules configured.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedSchedules.rows.map((s) => (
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
              page={pagedSchedules.window.page}
              pageSize={schedPageSize}
              onPageChange={setSchedPage}
              onPageSizeChange={setSchedPageSize}
              ariaLabel="Snapshot schedules pagination"
            />
          </div>
        </Card>

        <Sheet open={schedSheetOpen} onOpenChange={setSchedSheetOpen}>
          <SheetContent side="right" size="master-detail">
            <SheetHeader>
              <SheetTitle>Add Snapshot Schedule</SheetTitle>
              <SheetDescription>Configure automated dataset snapshots and retention TTL.</SheetDescription>
            </SheetHeader>
            <form onSubmit={handleCreateSchedule} className="flex flex-1 flex-col overflow-hidden">
              <SheetBody className="space-y-4">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">Schedule ID</label>
                  <Input
                    required
                    value={schedId}
                    onChange={(e) => setSchedId(e.target.value)}
                    placeholder="hourly-prod-datasets"
                    className="font-mono-gamja"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">Dataset</label>
                  <Input
                    required
                    value={schedDataset}
                    onChange={(e) => setSchedDataset(e.target.value)}
                    placeholder="prod-tables"
                    className="font-mono-gamja"
                  />
                </div>
                <div className="grid grid-cols-3 gap-3">
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-[#161616]">Interval (s)</label>
                    <Input
                      type="number"
                      min={60}
                      value={schedIntervalSecs}
                      onChange={(e) => setSchedIntervalSecs(e.target.value)}
                      className="font-mono-gamja tabular-nums"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-[#161616]">Keep Last</label>
                    <Input
                      type="number"
                      min={1}
                      value={schedKeepLast}
                      onChange={(e) => setSchedKeepLast(e.target.value)}
                      className="font-mono-gamja tabular-nums"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-[#161616]">Max Age (s)</label>
                    <Input
                      type="number"
                      min={60}
                      value={schedMaxAgeSecs}
                      onChange={(e) => setSchedMaxAgeSecs(e.target.value)}
                      className="font-mono-gamja tabular-nums"
                    />
                  </div>
                </div>
              </SheetBody>
              <SheetFooter>
                <Button type="button" variant="ghost" onClick={() => setSchedSheetOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" disabled={schedBusy}>
                  {schedBusy ? 'Saving...' : 'Save Schedule'}
                </Button>
              </SheetFooter>
            </form>
          </SheetContent>
        </Sheet>
      </TabsContent>
    </Tabs>
  );
}
