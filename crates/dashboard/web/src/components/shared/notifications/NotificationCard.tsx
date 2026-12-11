import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import type { NotificationItem, NotifyTone } from './model';

const TONE_CLASSES: Record<NotifyTone, string> = {
  info: 'border-rail-border bg-rail text-rail-ink',
  success: 'border-rail-hover bg-rail text-rail-ink',
  warning: 'border-warn/40 bg-warn-bg text-warn-strong',
  error: 'border-danger-vivid/40 bg-danger-bg text-danger-strong',
};

const DETAIL_CLASSES: Record<NotifyTone, string> = {
  info: 'text-rail-secondary',
  success: 'text-rail-secondary',
  warning: 'text-warn-strong/80',
  error: 'text-danger-strong/80',
};

const BAR_CLASSES: Record<NotifyTone, string> = {
  info: 'bg-rail-secondary',
  success: 'bg-success-vivid',
  warning: 'bg-warn',
  error: 'bg-danger-vivid',
};

/**
 * Countdown per tone. The progress bar's CSS animation is the only timer: its
 * `animationend` dismisses the card, and hover/focus pause it (see `.notify-timer`).
 */
const DURATION_CLASSES: Record<NotifyTone, string> = {
  info: '[--notify-ms:4s]',
  success: '[--notify-ms:4s]',
  warning: '[--notify-ms:7s]',
  error: '[--notify-ms:10s]',
};

function ToneIcon({ tone }: { tone: NotifyTone }) {
  if (tone === 'success') return <CheckCircle2 className="h-4 w-4 shrink-0 text-success-vivid" />;
  if (tone === 'error') return <AlertCircle className="h-4 w-4 shrink-0 text-danger-vivid" />;
  if (tone === 'warning') return <AlertTriangle className="h-4 w-4 shrink-0 text-warn" />;
  return <Info className="h-4 w-4 shrink-0 text-rail-secondary" />;
}

export interface NotificationCardProps {
  item: NotificationItem;
  visible?: boolean;
  onDismiss: (id: string) => void;
}

export function NotificationCard({ item, visible = true, onDismiss }: NotificationCardProps) {
  const { tone } = item;
  const runAction = () => {
    item.action?.onClick();
    if (!item.persist) onDismiss(item.id);
  };

  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      data-notify-id={item.id}
      data-notify-visible={visible ? 'true' : 'false'}
      className={cn(
        'notify-card notify-enter pointer-events-auto relative shrink-0 overflow-hidden rounded-xl border shadow-lg',
        TONE_CLASSES[tone],
      )}
    >
      <div className="flex items-start gap-2.5 px-3.5 py-2.5">
        <span className="mt-0.5">
          <ToneIcon tone={tone} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-start gap-1.5">
            <span className="line-clamp-2 min-w-0 text-xs font-medium" title={item.title}>
              {item.title}
            </span>
            {item.count > 1 && (
              <span className="shrink-0 text-2xs tabular-nums opacity-70">×{item.count}</span>
            )}
          </div>
          {item.detail && (
            <p className={cn('mt-0.5 line-clamp-3 text-2xs', DETAIL_CLASSES[tone])} title={item.detail}>
              {item.detail}
            </p>
          )}
        </div>
        {item.action && (
          <button
            type="button"
            onClick={runAction}
            className="shrink-0 rounded-md px-1.5 py-0.5 text-xs font-semibold underline-offset-2 transition-gamja-fast hover:underline"
          >
            {item.action.label}
          </button>
        )}
        <button
          type="button"
          onClick={() => onDismiss(item.id)}
          aria-label={t('notify.dismiss')}
          className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded opacity-75 transition-gamja-fast hover:opacity-100"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
      {!item.persist && (
        <div
          key={item.revision}
          data-testid="notify-timer"
          aria-hidden="true"
          onAnimationEnd={() => {
            if (visible) onDismiss(item.id);
          }}
          className={cn(
            'notify-timer absolute inset-x-0 bottom-0 h-0.5 opacity-60',
            BAR_CLASSES[tone],
            DURATION_CLASSES[tone],
          )}
        />
      )}
    </div>
  );
}
