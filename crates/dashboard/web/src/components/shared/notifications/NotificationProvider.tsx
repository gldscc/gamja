import * as React from 'react';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import {
  DOCK_CLASS,
  DockContext,
  type DockFootprint,
  type DockNotificationState,
} from './dock';
import {
  type NotificationItem,
  type NotifyInput,
  pushNotification,
  removeNotification,
  type ToastTone,
  toneFromToast,
} from './model';
import { NotificationCard } from './NotificationCard';

interface NotificationContextValue {
  /** Structured notification for user-action results and system events. */
  notify: (input: NotifyInput) => void;
  /** Shorthand for a title-only notification. */
  toast: (message: string, tone?: ToastTone) => void;
  /** Remove by notification id or dedup key. */
  dismiss: (idOrKey: string) => void;
  dismissAll: () => void;
}

const NotificationContext = React.createContext<NotificationContextValue | null>(null);

let nextId = 0;
const newId = () => `notify-${++nextId}`;

/**
 * Transient bottom-right notifications. Data-load failures stay inline
 * (`ErrorState`/`StaleNotice`); this stack is for user-action results and system events.
 */
export function NotificationProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = React.useState<NotificationItem[]>([]);
  const [footprint, setFootprint] = React.useState<DockFootprint>('none');

  const notify = React.useCallback((input: NotifyInput) => {
    setItems((prev) => pushNotification(prev, input, newId));
  }, []);
  const toast = React.useCallback(
    (message: string, tone: ToastTone = 'default') => notify({ title: message, tone: toneFromToast(tone) }),
    [notify],
  );
  const dismiss = React.useCallback((idOrKey: string) => {
    setItems((prev) => removeNotification(prev, idOrKey));
  }, []);
  const dismissAll = React.useCallback(() => setItems([]), []);

  const hasNotifications = items.length > 0;
  const dockNotifications: DockNotificationState = hasNotifications ? 'active' : 'idle';
  const dockValue = React.useMemo(
    () => ({ reportFootprint: setFootprint, notifications: dockNotifications }),
    [dockNotifications],
  );
  const value = React.useMemo(() => ({ notify, toast, dismiss, dismissAll }), [notify, toast, dismiss, dismissAll]);

  return (
    <NotificationContext.Provider value={value}>
      <DockContext.Provider value={dockValue}>
        {children}
        <section
          aria-label={t('notify.region')}
          aria-live="polite"
          data-dock={footprint}
          data-dock-notifications={dockNotifications}
          className={cn(DOCK_CLASS.notifications, 'pointer-events-none flex flex-col gap-2')}
        >
          {items.length > 1 && (
            <button
              type="button"
              onClick={dismissAll}
              className="pointer-events-auto shrink-0 self-end rounded-full bg-rail/80 px-2.5 py-0.5 text-2xs font-medium text-rail-ink shadow transition-gamja-fast hover:bg-rail"
            >
              {t('notify.dismiss_all')}
            </button>
          )}
          {hasNotifications && (
            <div
              className={cn(
                DOCK_CLASS.notificationsList,
                'pointer-events-auto flex min-h-0 flex-col gap-2 overflow-x-hidden overflow-y-auto overscroll-contain',
              )}
            >
              {items.map((item) => (
                <NotificationCard key={item.id} item={item} onDismiss={dismiss} />
              ))}
            </div>
          )}
        </section>
      </DockContext.Provider>
    </NotificationContext.Provider>
  );
}

export function useNotifications(): NotificationContextValue {
  const ctx = React.useContext(NotificationContext);
  if (!ctx) {
    throw new Error('useNotifications must be used within a NotificationProvider');
  }
  return ctx;
}

/** Same hook under the name most call sites use for title-only `toast()` results. */
export const useToast = useNotifications;
