import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  deleteUserWebhook,
  getUserWebhookDlq,
  getUserWebhooks,
  replayUserWebhookDlq,
  testUserWebhook,
  upsertUserWebhook,
} from '@/lib/api';
import type { HookConfig, HookDlqEntry, HookPreset } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface CreateUserWebhookInput {
  id: string;
  name: string;
  preset: HookPreset;
  url: string;
  eventFilter: string;
  secret: string;
  dedupSecs: string;
  enabled: boolean;
}

export function useUserWebhooks(csrfToken: string) {
  const { toast } = useToast();
  const [hooks, setHooks] = React.useState<HookConfig[]>([]);
  const [dlq, setDlq] = React.useState<HookDlqEntry[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busyHookId, setBusyHookId] = React.useState<string | null>(null);
  const [busyDlqId, setBusyDlqId] = React.useState<string | null>(null);
  const [replayingAll, setReplayingAll] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const loadReq = useLatestRequest();

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    await loadReq.run(
      () => Promise.allSettled([getUserWebhooks(), getUserWebhookDlq()]),
      ([hooksRes, dlqRes]) => {
        if (hooksRes.status === 'fulfilled') {
          setHooks(hooksRes.value.hooks ?? []);
        } else if (!(hooksRes.reason instanceof ApiError && hooksRes.reason.status === 404)) {
          toast(t('webhooks.load_failed'), 'error');
        }
        if (dlqRes.status === 'fulfilled') {
          setDlq(dlqRes.value.entries ?? []);
        }
      },
      undefined,
      () => setLoading(false),
    );
  }, [loadReq, toast]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const saveHook = React.useCallback(
    async (input: CreateUserWebhookInput): Promise<boolean> => {
      if (!input.id.trim() || !input.name.trim() || !input.url.trim() || saving) return false;
      setSaving(true);
      try {
        const eventTypes = input.eventFilter
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
        await upsertUserWebhook(
          {
            id: input.id.trim(),
            name: input.name.trim(),
            preset: input.preset,
            url: input.url.trim(),
            enabled: input.enabled,
            dedup_window_secs: Math.max(0, Number(input.dedupSecs) || 0),
            ...(input.secret.trim() ? { secret: input.secret.trim() } : {}),
            filter: {
              event_types: eventTypes,
              min_severity: 'info',
              subjects: [],
            },
          },
          csrfToken,
        );
        toast(t('webhooks.saved', { name: input.name.trim() }), 'success');
        await loadAll();
        return true;
      } catch (err) {
        toast(
          err instanceof ApiError
            ? t('webhooks.save_failed_status', { status: err.status })
            : t('webhooks.save_failed'),
          'error',
        );
        return false;
      } finally {
        setSaving(false);
      }
    },
    [csrfToken, loadAll, saving, toast],
  );

  const toggleHook = React.useCallback(
    async (hook: HookConfig, nextEnabled: boolean) => {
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
        toast(
          t(nextEnabled ? 'webhooks.toggled_on' : 'webhooks.toggled_off', { name: hook.name }),
          'success',
        );
      } catch (err) {
        toast(
          err instanceof ApiError
            ? t('webhooks.update_failed_status', { status: err.status })
            : t('webhooks.update_failed'),
          'error',
        );
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, toast],
  );

  const testHook = React.useCallback(
    async (hook: HookConfig) => {
      setBusyHookId(hook.id);
      try {
        const res = await testUserWebhook(hook.id, csrfToken);
        toast(
          res.ok
            ? t('webhooks.test_delivered', { name: hook.name })
            : t('webhooks.test_queued', { name: hook.name }),
          res.ok ? 'success' : 'warning',
        );
        await loadAll();
      } catch (err) {
        toast(
          err instanceof ApiError
            ? t('webhooks.test_failed_status', { status: err.status })
            : t('webhooks.test_failed'),
          'error',
        );
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, loadAll, toast],
  );

  const deleteHook = React.useCallback(
    async (hook: HookConfig) => {
      setBusyHookId(hook.id);
      try {
        await deleteUserWebhook(hook.id, csrfToken);
        toast(t('webhooks.deleted', { name: hook.name }), 'success');
        await loadAll();
      } catch (err) {
        toast(
          err instanceof ApiError
            ? t('webhooks.delete_failed_status', { status: err.status })
            : t('webhooks.delete_failed'),
          'error',
        );
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, loadAll, toast],
  );

  const replayOne = React.useCallback(
    async (entryId: string) => {
      setBusyDlqId(entryId);
      try {
        await replayUserWebhookDlq(entryId, csrfToken);
        toast(t('webhooks.replayed', { id: entryId }), 'success');
        await loadAll();
      } catch (err) {
        toast(
          err instanceof ApiError
            ? t('webhooks.replay_failed_status', { status: err.status })
            : t('webhooks.replay_failed'),
          'error',
        );
      } finally {
        setBusyDlqId(null);
      }
    },
    [csrfToken, loadAll, toast],
  );

  const replayAll = React.useCallback(async () => {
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
      t('webhooks.replay_finished', { ok: okCount, failed: errCount }),
      errCount > 0 ? 'warning' : 'success',
    );
    await loadAll();
    setReplayingAll(false);
  }, [csrfToken, dlq, loadAll, replayingAll, toast]);

  return {
    hooks,
    dlq,
    loading,
    busyHookId,
    busyDlqId,
    replayingAll,
    saving,
    loadAll,
    saveHook,
    toggleHook,
    testHook,
    deleteHook,
    replayOne,
    replayAll,
  };
}
