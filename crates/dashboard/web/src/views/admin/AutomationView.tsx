import * as React from 'react';
import { loadBackupSchedules } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps, SnapshotSchedule } from '@/components/admin/types';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  getHookDlq,
  getHooks,
  getOutboxEvents,
  subscribeOutboxStream,
} from '@/lib/api';
import type { HookConfig, HookDlqEntry, OutboxEventRecord } from '@/lib/types';
import { DlqTab } from './automation/DlqTab';
import { HooksCard } from './automation/HooksCard';
import { OutboxStreamCard } from './automation/OutboxStreamCard';
import { SnapshotsDrTab } from './automation/SnapshotsDrTab';

export function AutomationView({ snapshot, csrfToken }: AdminViewsSharedProps) {
  const [tab, setTab] = React.useState<'hooks' | 'dlq' | 'dr'>('hooks');
  const [hooks, setHooks] = React.useState<HookConfig[]>([]);
  const [dlq, setDlq] = React.useState<HookDlqEntry[]>([]);
  const [events, setEvents] = React.useState<OutboxEventRecord[]>([]);
  const [schedules, setSchedules] = React.useState<SnapshotSchedule[]>([]);
  const [streaming, setStreaming] = React.useState(true);
  const loadReq = useLatestRequest();

  const loadAll = React.useCallback(async () => {
    await loadReq.run(
      () =>
        Promise.allSettled([
          getHooks(),
          getHookDlq(),
          getOutboxEvents({ since_seq: 0, limit: 100 }),
          loadBackupSchedules(),
        ]),
      ([hooksRes, dlqRes, outboxRes, schedRes]) => {
        if (hooksRes.status === 'fulfilled') setHooks(hooksRes.value.hooks ?? []);
        if (dlqRes.status === 'fulfilled') setDlq(dlqRes.value.entries ?? []);
        if (outboxRes.status === 'fulfilled') {
          setEvents([...(outboxRes.value.events ?? [])].reverse());
        }
        if (schedRes.status === 'fulfilled') setSchedules(schedRes.value);
      },
    );
  }, [loadReq]);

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

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v as 'hooks' | 'dlq' | 'dr')}>
      <TabsList>
        <TabsTrigger value="hooks">Hooks</TabsTrigger>
        <TabsTrigger value="dlq">DLQ</TabsTrigger>
        <TabsTrigger value="dr">Snapshots & DR</TabsTrigger>
      </TabsList>

      <TabsContent value="hooks" className="space-y-4">
        <HooksCard
          hooks={hooks}
          csrfToken={csrfToken}
          onHooksChange={setHooks}
          onReload={loadAll}
        />
        <OutboxStreamCard
          events={events}
          streaming={streaming}
          onToggleStreaming={() => setStreaming((prev) => !prev)}
        />
      </TabsContent>

      <TabsContent value="dlq" className="space-y-4">
        <DlqTab dlq={dlq} csrfToken={csrfToken} onReload={loadAll} />
      </TabsContent>

      <TabsContent value="dr" className="space-y-4">
        <SnapshotsDrTab
          schedules={schedules}
          oldestPinTtlSecs={snapshot.agents[0]?.snapshot_pin_ttl_secs ?? null}
          csrfToken={csrfToken}
          onReload={loadAll}
        />
      </TabsContent>
    </Tabs>
  );
}
