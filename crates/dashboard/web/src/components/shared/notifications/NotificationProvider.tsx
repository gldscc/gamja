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

const VISIBILITY_THRESHOLDS = [0, 0.25, 0.5, 0.75, 1];

function revealCardInList(list: HTMLElement, card: HTMLElement) {
  if (list.scrollHeight <= list.clientHeight) {
    return;
  }
  const listRect = list.getBoundingClientRect();
  const cardRect = card.getBoundingClientRect();
  const cardTop = cardRect.top - listRect.top + list.scrollTop;
  const cardBottom = cardRect.bottom - listRect.top + list.scrollTop;
  const visibleTop = list.scrollTop;
  const visibleBottom = visibleTop + list.clientHeight;

  if (cardRect.height >= list.clientHeight || cardTop < visibleTop) {
    list.scrollTop = cardTop;
  } else if (cardBottom > visibleBottom) {
    list.scrollTop = cardBottom - list.clientHeight;
  }
}

function isCardVisibleInList(entry: IntersectionObserverEntry): boolean {
  if (!entry.isIntersecting) return false;
  const cardHeight = entry.boundingClientRect.height;
  const rootHeight = entry.rootBounds?.height ?? 0;
  if (cardHeight <= 0 || rootHeight <= 0) return true;
  const requiredHeight = Math.min(cardHeight, rootHeight) * 0.5;
  return entry.intersectionRect.height >= requiredHeight;
}

/**
 * Transient bottom-right notifications. Data-load failures stay inline
 * (`ErrorState`/`StaleNotice`); this stack is for user-action results and system events.
 */
export function NotificationProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = React.useState<NotificationItem[]>([]);
  const [footprint, setFootprint] = React.useState<DockFootprint>('none');
  const [hiddenIds, setHiddenIds] = React.useState<ReadonlySet<string>>(() => new Set());
  const listRef = React.useRef<HTMLDivElement | null>(null);
  const prevRevisionsRef = React.useRef<Map<string, number>>(new Map());
  const prevFootprintRef = React.useRef<DockFootprint>(footprint);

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

  // Bring newly arrived or updated notifications into the scroll viewport before paint so
  // incoming feedback is immediately visible even when older notices fill the compact band.
  React.useLayoutEffect(() => {
    const prev = prevRevisionsRef.current;
    const enteredPanel = prevFootprintRef.current !== 'panel' && footprint === 'panel';
    prevFootprintRef.current = footprint;

    let focusedId: string | null = null;
    for (const item of items) {
      if (prev.get(item.id) !== item.revision) {
        focusedId = item.id;
      }
    }
    prevRevisionsRef.current = new Map(items.map((item) => [item.id, item.revision]));

    if (!focusedId && enteredPanel) {
      for (let i = items.length - 1; i >= 0; i -= 1) {
        if (!items[i]?.persist) {
          focusedId = items[i]!.id;
          break;
        }
      }
    }

    const listEl = listRef.current;
    if (!focusedId || !listEl) return;
    for (const child of Array.from(listEl.children)) {
      if (child instanceof HTMLElement && child.dataset.notifyId === focusedId) {
        revealCardInList(listEl, child);
        break;
      }
    }
  }, [items, footprint]);

  // Pause countdowns for notifications scrolled outside the bounded list viewport so
  // transient feedback never expires unseen while the user reads another notice.
  React.useEffect(() => {
    const activeIds = new Set(items.map((item) => item.id));
    setHiddenIds((prev) => {
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (activeIds.has(id)) {
          next.add(id);
        } else {
          changed = true;
        }
      }
      return changed ? next : prev;
    });

    const listEl = listRef.current;
    if (!hasNotifications || !listEl || typeof IntersectionObserver === 'undefined') {
      return undefined;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        setHiddenIds((prev) => {
          let next: Set<string> | null = null;
          for (const entry of entries) {
            const id = (entry.target as HTMLElement).dataset.notifyId;
            if (!id) continue;
            const shouldHide = !isCardVisibleInList(entry);
            const wasHidden = (next ?? prev).has(id);
            if (shouldHide !== wasHidden) {
              next ??= new Set(prev);
              if (shouldHide) {
                next.add(id);
              } else {
                next.delete(id);
              }
            }
          }
          return next ?? prev;
        });
      },
      { root: listEl, threshold: VISIBILITY_THRESHOLDS },
    );

    for (const child of Array.from(listEl.children)) {
      if (child instanceof HTMLElement && child.dataset.notifyId) {
        observer.observe(child);
      }
    }

    return () => observer.disconnect();
  }, [items, hasNotifications]);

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
              ref={listRef}
              className={cn(
                DOCK_CLASS.notificationsList,
                'pointer-events-auto flex min-h-0 flex-col gap-2 overflow-x-hidden overflow-y-auto overscroll-contain',
              )}
            >
              {items.map((item) => (
                <NotificationCard
                  key={item.id}
                  item={item}
                  visible={!hiddenIds.has(item.id)}
                  onDismiss={dismiss}
                />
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
