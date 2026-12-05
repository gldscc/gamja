import * as React from 'react';
import { useNotifications } from '@/components/shared/notifications';
import { loadErrorDetail } from '@/components/shared/state';
import { t } from '@/lib/i18n';
import type { SyncState } from './useConsolePolling';

const SYNC_KEY = 'sync';

/**
 * Turn admin sync transitions into notifications: a persistent error when a live
 * connection drops, replaced by a short "restored" note when it comes back. A failed
 * first load is left to the inline ErrorState, so it never notifies.
 */
export function useSyncNotifications(sync: SyncState, onRetry: () => Promise<void> | void): void {
  const { notify, dismiss } = useNotifications();
  const prevStatus = React.useRef(sync.status);
  const notified = React.useRef(false);
  const retryRef = React.useRef(onRetry);
  retryRef.current = onRetry;

  React.useEffect(() => {
    const prev = prevStatus.current;
    prevStatus.current = sync.status;
    if (prev === sync.status) return;

    if (prev === 'live' && sync.status === 'error') {
      notified.current = true;
      notify({
        key: SYNC_KEY,
        tone: 'error',
        persist: true,
        title: t('notify.sync_lost'),
        detail: sync.error ? loadErrorDetail(sync.error) : undefined,
        action: { label: t('state.try_again'), onClick: () => void retryRef.current() },
      });
    } else if (notified.current && sync.status === 'live') {
      notified.current = false;
      notify({ key: SYNC_KEY, tone: 'success', title: t('notify.sync_restored') });
    } else if (notified.current && sync.status === 'loading') {
      // Signed out or the workspace reset: the lost connection no longer applies.
      notified.current = false;
      dismiss(SYNC_KEY);
    }
  }, [sync.status, sync.error, notify, dismiss]);
}
