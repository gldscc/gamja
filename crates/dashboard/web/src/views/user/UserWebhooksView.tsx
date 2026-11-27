import * as React from 'react';
import { Play, Plus, RefreshCw, RotateCcw, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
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
  deleteUserWebhook,
  getUserWebhookDlq,
  getUserWebhooks,
  replayUserWebhookDlq,
  testUserWebhook,
  upsertUserWebhook,
} from '@/lib/api';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { HookConfig, HookDlqEntry, HookPreset, Locale } from '@/lib/types';

export interface UserWebhooksViewProps {
  csrfToken: string;
  locale: Locale;
}

const PRESET_EVENTS = [
  'object.created',
  'object.deleted',
  'table.item.*',
  'registry.image.pushed',
] as const;

export function UserWebhooksView({ csrfToken, locale }: UserWebhooksViewProps) {
  const { toast } = useToast();
  const [tab, setTab] = React.useState<'hooks' | 'dlq'>('hooks');

  const [hooks, setHooks] = React.useState<HookConfig[]>([]);
  const [dlq, setDlq] = React.useState<HookDlqEntry[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busyHookId, setBusyHookId] = React.useState<string | null>(null);
  const [busyDlqId, setBusyDlqId] = React.useState<string | null>(null);
  const [replayingAll, setReplayingAll] = React.useState(false);

  const [hookPage, setHookPage] = React.useState(1);
  const [hookPageSize, setHookPageSize] = React.useState(5);
  const [dlqPage, setDlqPage] = React.useState(1);
  const [dlqPageSize, setDlqPageSize] = React.useState(5);

  // Add webhook sheet
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [hookId, setHookId] = React.useState('');
  const [hookName, setHookName] = React.useState('');
  const [preset, setPreset] = React.useState<HookPreset>('webhook');
  const [url, setUrl] = React.useState('');
  const [eventFilter, setEventFilter] = React.useState('object.created, object.deleted');
  const [secret, setSecret] = React.useState('');
  const [dedupSecs, setDedupSecs] = React.useState('30');
  const [enabled, setEnabled] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    const [hooksRes, dlqRes] = await Promise.allSettled([getUserWebhooks(), getUserWebhookDlq()]);
    if (hooksRes.status === 'fulfilled') {
      setHooks(hooksRes.value.hooks ?? []);
    } else if (!(hooksRes.reason instanceof ApiError && hooksRes.reason.status === 404)) {
      toast('Failed to load webhooks.', 'error');
    }
    if (dlqRes.status === 'fulfilled') {
      setDlq(dlqRes.value.entries ?? []);
    }
    setLoading(false);
  }, [toast]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  function toggleEventToken(evName: string) {
    const tokens = eventFilter
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const next = tokens.includes(evName)
      ? tokens.filter((item) => item !== evName)
      : [...tokens, evName];
    setEventFilter(next.join(', '));
  }

  async function handleSaveHook(e: React.FormEvent) {
    e.preventDefault();
    if (!hookId.trim() || !hookName.trim() || !url.trim() || saving) return;
    setSaving(true);
    try {
      const eventTypes = eventFilter
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      await upsertUserWebhook(
        {
          id: hookId.trim(),
          name: hookName.trim(),
          preset,
          url: url.trim(),
          enabled,
          dedup_window_secs: Math.max(0, Number(dedupSecs) || 0),
          ...(secret.trim() ? { secret: secret.trim() } : {}),
          filter: {
            event_types: eventTypes,
            min_severity: 'info',
            subjects: [],
          },
        },
        csrfToken,
      );
      toast(`Saved webhook ${hookName.trim()}.`, 'success');
      setSheetOpen(false);
      setHookId('');
      setHookName('');
      setUrl('');
      setSecret('');
      await loadAll();
    } catch (err) {
      toast(
        err instanceof ApiError ? `Save failed (${err.status}).` : 'Failed to save webhook.',
        'error',
      );
    } finally {
      setSaving(false);
    }
  }

  async function handleToggle(hook: HookConfig, nextEnabled: boolean) {
    setBusyHookId(hook.id);
    try {
      await upsertUserWebhook(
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
      setHooks((prev) => prev.map((h) => (h.id === hook.id ? { ...h, enabled: nextEnabled } : h)));
      toast(`${nextEnabled ? 'Enabled' : 'Disabled'} ${hook.name}.`, 'success');
    } catch (err) {
      toast(err instanceof ApiError ? `Update failed (${err.status}).` : 'Update failed.', 'error');
    } finally {
      setBusyHookId(null);
    }
  }

  async function handleTest(hook: HookConfig) {
    setBusyHookId(hook.id);
    try {
      const res = await testUserWebhook(hook.id, csrfToken);
      toast(
        res.ok ? `Delivered test event to ${hook.name}.` : `Test queued/failed for ${hook.name}.`,
        res.ok ? 'success' : 'warning',
      );
      await loadAll();
    } catch (err) {
      toast(err instanceof ApiError ? `Test failed (${err.status}).` : 'Test failed.', 'error');
    } finally {
      setBusyHookId(null);
    }
  }

  async function handleDelete(hook: HookConfig) {
    setBusyHookId(hook.id);
    try {
      await deleteUserWebhook(hook.id, csrfToken);
      toast(`Deleted ${hook.name}.`, 'success');
      await loadAll();
    } catch (err) {
      toast(err instanceof ApiError ? `Delete failed (${err.status}).` : 'Delete failed.', 'error');
    } finally {
      setBusyHookId(null);
    }
  }

  async function handleReplayOne(entryId: string) {
    setBusyDlqId(entryId);
    try {
      await replayUserWebhookDlq(entryId, csrfToken);
      toast(`Replayed DLQ entry ${entryId}.`, 'success');
      await loadAll();
    } catch (err) {
      toast(err instanceof ApiError ? `Replay failed (${err.status}).` : 'Replay failed.', 'error');
    } finally {
      setBusyDlqId(null);
    }
  }

  async function handleReplayAll() {
    if (dlq.length === 0 || replayingAll) return;
    setReplayingAll(true);
    let okCount = 0;
    let errCount = 0;
    for (const entry of dlq) {
      try {
        await replayUserWebhookDlq(entry.entry_id, csrfToken);
        okCount += 1;
      } catch {
        errCount += 1;
      }
    }
    toast(
      `Replay finished: ${okCount} succeeded, ${errCount} failed.`,
      errCount > 0 ? 'warning' : 'success',
    );
    await loadAll();
    setReplayingAll(false);
  }

  const pagedHooks = paginateSlice(hooks, hookPage, hookPageSize);
  const pagedDlq = paginateSlice(dlq, dlqPage, dlqPageSize);
  const activeTokens = new Set(
    eventFilter
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v === 'dlq' ? 'dlq' : 'hooks')}>
      <TabsList>
        <TabsTrigger value="hooks">Webhooks</TabsTrigger>
        <TabsTrigger value="dlq">DLQ</TabsTrigger>
      </TabsList>

      <TabsContent value="hooks" className="space-y-4">
        <Card className="overflow-hidden">
          <CardHeader className="flex-wrap">
            <CardTitle>{t('user.webhooks', undefined, locale)}</CardTitle>
            <div className="flex items-center gap-2">
              <Button variant="primary" size="sm" onClick={() => setSheetOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>Add webhook</span>
              </Button>
              <Button variant="secondary" size="sm" onClick={() => void loadAll()} disabled={loading}>
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{t('nav.refresh', undefined, locale)}</span>
              </Button>
            </div>
          </CardHeader>

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Preset</TableHead>
                <TableHead>URL</TableHead>
                <TableHead>Events</TableHead>
                <TableHead>Enabled</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedHooks.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-xs text-[#595959]">
                    {loading ? 'Loading webhooks...' : 'No resource webhooks configured.'}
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
                    <TableCell className="max-w-xs truncate font-mono-gamja text-xs text-[#595959]">
                      {h.filter?.event_types?.length ? h.filter.event_types.join(', ') : '*'}
                    </TableCell>
                    <TableCell>
                      <Switch
                        checked={h.enabled}
                        disabled={busyHookId === h.id}
                        onCheckedChange={(checked) => void handleToggle(h, checked)}
                        aria-label={`Toggle ${h.name}`}
                      />
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={busyHookId === h.id}
                          onClick={() => void handleTest(h)}
                        >
                          <Play className="h-3 w-3" />
                          <span>Test</span>
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={busyHookId === h.id}
                          onClick={() => void handleDelete(h)}
                          aria-label={`Delete ${h.name}`}
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>{t('user.delete', undefined, locale)}</span>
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
            ariaLabel="User webhooks pagination"
          />
        </Card>
      </TabsContent>

      <TabsContent value="dlq" className="space-y-4">
        <Card className="overflow-hidden">
          <CardHeader className="flex-wrap">
            <CardTitle>Dead-Letter Queue</CardTitle>
            <Button
              variant="primary"
              size="sm"
              disabled={dlq.length === 0 || replayingAll}
              onClick={() => void handleReplayAll()}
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
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-xs text-[#595959]">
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
            ariaLabel="User webhook DLQ pagination"
          />
        </Card>
      </TabsContent>

      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>Add Webhook</SheetTitle>
            <SheetDescription>Subscribe to S3, Table CDC, or OCI Registry events.</SheetDescription>
          </SheetHeader>
          <form onSubmit={handleSaveHook} className="flex flex-1 flex-col overflow-hidden">
            <SheetBody className="space-y-4">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Webhook ID</label>
                <Input
                  required
                  value={hookId}
                  onChange={(e) => setHookId(e.target.value)}
                  placeholder="rag-ingest-hook"
                  className="font-mono-gamja"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Display Name</label>
                <Input
                  required
                  value={hookName}
                  onChange={(e) => setHookName(e.target.value)}
                  placeholder="RAG Pipeline Trigger"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Provider Preset</label>
                <Select value={preset} onValueChange={(v) => setPreset(v as HookPreset)}>
                  <SelectTrigger aria-label="Webhook provider preset">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="webhook">Webhook (HMAC)</SelectItem>
                    <SelectItem value="slack">Slack</SelectItem>
                    <SelectItem value="discord">Discord</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Destination URL</label>
                <Input
                  type="url"
                  required
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://hooks.example.com/events"
                  className="font-mono-gamja"
                />
              </div>

              <div className="space-y-2">
                <label className="block text-xs font-medium text-[#161616]">Event Filter</label>
                <div className="flex flex-wrap gap-1.5">
                  {PRESET_EVENTS.map((evName) => {
                    const active = activeTokens.has(evName);
                    return (
                      <Button
                        key={evName}
                        type="button"
                        size="sm"
                        variant={active ? 'primary' : 'secondary'}
                        onClick={() => toggleEventToken(evName)}
                        className="font-mono-gamja text-[11px]"
                      >
                        {evName}
                      </Button>
                    );
                  })}
                </div>
                <Input
                  value={eventFilter}
                  onChange={(e) => setEventFilter(e.target.value)}
                  placeholder="object.created, table.item.*"
                  className="font-mono-gamja text-xs"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">Dedup (secs)</label>
                  <Input
                    type="number"
                    min={0}
                    max={86400}
                    value={dedupSecs}
                    onChange={(e) => setDedupSecs(e.target.value)}
                    className="font-mono-gamja tabular-nums"
                  />
                </div>
                <div className="flex items-end justify-between rounded-lg border border-[#e7e7e7] px-3 py-2">
                  <span className="text-xs font-medium text-[#161616]">Enabled</span>
                  <Switch checked={enabled} onCheckedChange={setEnabled} aria-label="Webhook enabled" />
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">HMAC Secret</label>
                <Input
                  type="password"
                  autoComplete="new-password"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder="Optional signing secret"
                />
              </div>
            </SheetBody>
            <SheetFooter>
              <Button type="button" variant="ghost" onClick={() => setSheetOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={saving}>
                {saving ? 'Saving...' : 'Save Webhook'}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>
    </Tabs>
  );
}
