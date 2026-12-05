import * as React from 'react';
import { RotateCw } from 'lucide-react';
import { ageText, loadErrorDetail } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import type { SyncState } from '@/hooks/useConsolePolling';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';

export interface SyncIndicatorProps {
  sync: SyncState;
  onRetry: () => Promise<void> | void;
}

/** Re-render once a second so relative ages stay current without re-polling. */
function useNow(intervalMs = 1000): number {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs]);
  return now;
}

/**
 * Header badge for the freshness of polled admin data: live with its age, still
 * connecting, or disconnected while the last good snapshot stays on screen.
 */
export function SyncIndicator({ sync, onRetry }: SyncIndicatorProps) {
  const now = useNow();
  const [retrying, setRetrying] = React.useState(false);

  if (sync.status === 'error') {
    const label =
      sync.updatedAt === null
        ? t('sync.unreachable')
        : t('sync.lost', { age: ageText(sync.updatedAt, now) });
    return (
      <div
        role="status"
        title={sync.error ? loadErrorDetail(sync.error) : undefined}
        className="flex items-center gap-1.5 rounded-md border border-warn-line bg-warn-bg py-0.5 pr-0.5 pl-2 text-xs text-warn-strong"
      >
        <span aria-hidden className="h-2 w-2 shrink-0 rounded-full bg-warn" />
        <span className="hidden truncate sm:inline">{label}</span>
        <Button
          size="sm"
          variant="ghost"
          disabled={retrying}
          onClick={() => {
            setRetrying(true);
            Promise.resolve(onRetry()).finally(() => setRetrying(false));
          }}
          className="h-6 px-2 text-warn-strong hover:bg-warn-line/40 hover:text-warn-strong"
          aria-label={t('state.try_again')}
        >
          <RotateCw className={cn('h-3 w-3', retrying && 'animate-spin')} />
          <span className="sm:hidden">{t('state.try_again')}</span>
        </Button>
      </div>
    );
  }

  const live = sync.status === 'live' && sync.updatedAt !== null;
  return (
    <div role="status" className="flex items-center gap-1.5 px-1 text-xs text-muted">
      <span
        aria-hidden
        className={cn('h-2 w-2 shrink-0 rounded-full', live ? 'bg-success' : 'animate-pulse bg-line-strong')}
      />
      <span className="hidden sm:inline">
        {live && sync.updatedAt !== null
          ? t('sync.live', { age: ageText(sync.updatedAt, now) })
          : t('sync.connecting')}
      </span>
    </div>
  );
}
