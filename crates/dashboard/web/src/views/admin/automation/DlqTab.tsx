import * as React from 'react';
import { HookDlqTable } from '@/components/shared/HookDlqTable';
import { useToast } from '@/components/shared/notifications';
import { ApiError, replayHookDlq } from '@/lib/api';
import { t } from '@/lib/i18n';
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

  return (
    <HookDlqTable
      entries={dlq}
      busyEntryId={busyDlqId}
      replayingAll={replayingAll}
      onReplayOne={(entryId) => void handleReplayOne(entryId)}
      onReplayAll={() => void handleReplayAll()}
      labels={{
        title: t('dlq.title'),
        replayAll: t('dlq.replay_all'),
        replayingAll: t('dlq.replaying_all'),
        replay: t('ops.hooks.replay'),
        emptyMessage: t('empty.dlq'),
        paginationAriaLabel: t('dlq.pagination'),
        columns: {
          entryId: t('dlq.col_entry_id'),
          hookId: t('hooks.hook_id'),
          eventType: t('dlq.col_event_type'),
          attempts: t('dlq.col_attempts'),
          lastError: t('dlq.col_last_error'),
          action: t('common.action'),
        },
      }}
    />
  );
}
