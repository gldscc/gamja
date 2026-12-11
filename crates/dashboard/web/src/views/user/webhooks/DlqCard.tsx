import { HookDlqTable } from '@/components/shared/HookDlqTable';
import { t } from '@/lib/i18n';
import type { HookDlqEntry } from '@/lib/types';

export interface DlqCardProps {
  dlq: HookDlqEntry[];
  busyDlqId: string | null;
  replayingAll: boolean;
  onReplayOne: (entryId: string) => void;
  onReplayAll: () => void;
}

export function DlqCard({
  dlq,
  busyDlqId,
  replayingAll,
  onReplayOne,
  onReplayAll,
}: DlqCardProps) {
  return (
    <HookDlqTable
      entries={dlq}
      busyEntryId={busyDlqId}
      replayingAll={replayingAll}
      onReplayOne={onReplayOne}
      onReplayAll={onReplayAll}
      labels={{
        title: t('webhooks.dlq_title'),
        replayAll: t('webhooks.replay_all'),
        replayingAll: t('webhooks.replaying_all'),
        replay: t('webhooks.replay'),
        emptyMessage: t('empty.dlq'),
        paginationAriaLabel: t('webhooks.dlq_pagination'),
        columns: {
          entryId: t('webhooks.col_entry_id'),
          hookId: t('webhooks.col_hook_id'),
          eventType: t('webhooks.col_event_type'),
          attempts: t('webhooks.col_attempts'),
          lastError: t('webhooks.col_last_error'),
          action: t('common.action'),
        },
      }}
    />
  );
}
