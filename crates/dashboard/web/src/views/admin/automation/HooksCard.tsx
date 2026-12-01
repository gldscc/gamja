import * as React from 'react';
import { Play, Plus, Trash2 } from 'lucide-react';
import { HookCreateSheet } from '@/components/admin/HookCreateSheet';
import { StatusPill } from '@/components/admin/StatusPill';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError, deleteHook, testHook, upsertHook } from '@/lib/api';
import type { HookConfig } from '@/lib/types';

export interface HooksCardProps {
  hooks: HookConfig[];
  csrfToken: string;
  onHooksChange: React.Dispatch<React.SetStateAction<HookConfig[]>>;
  onReload: () => Promise<void>;
}

export function HooksCard({ hooks, csrfToken, onHooksChange, onReload }: HooksCardProps) {
  const { toast } = useToast();
  const [hookSheetOpen, setHookSheetOpen] = React.useState(false);
  const [busyHookId, setBusyHookId] = React.useState<string | null>(null);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);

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
      onHooksChange((prev) =>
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
      toast(
        res.ok
          ? `Delivered test event to ${hook.name}`
          : `Test delivery queued/failed for ${hook.name}`,
        res.ok ? 'success' : 'warning',
      );
      await onReload();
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
      await onReload();
    } catch (err) {
      toast(err instanceof ApiError ? `Delete failed (${err.status})` : 'Delete failed', 'error');
    } finally {
      setBusyHookId(null);
    }
  }

  const paged = paginateSlice(hooks, page, pageSize);

  return (
    <>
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
              {paged.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                    No hooks configured.
                  </TableCell>
                </TableRow>
              ) : (
                paged.rows.map((h) => (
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
            page={paged.window.page}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            ariaLabel="Hooks pagination"
          />
        </div>
      </Card>

      <HookCreateSheet
        open={hookSheetOpen}
        onOpenChange={setHookSheetOpen}
        csrfToken={csrfToken}
        onSaved={() => void onReload()}
      />
    </>
  );
}
