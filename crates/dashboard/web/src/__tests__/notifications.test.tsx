import * as React from 'react';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import {
  type DockFootprint,
  NotificationProvider,
  type NotifyInput,
  useDockFootprint,
  useNotifications,
} from '@/components/shared/notifications';
import { MAX_VISIBLE_NOTIFICATIONS } from '@/components/shared/notifications/model';
import type { SyncState } from '@/hooks/useConsolePolling';
import { useSyncNotifications } from '@/hooks/useSyncNotifications';
import { ApiError } from '@/lib/api';

type Api = ReturnType<typeof useNotifications>;

function renderWithApi(children?: React.ReactNode) {
  const ref: { current: Api | null } = { current: null };
  function Capture() {
    ref.current = useNotifications();
    return null;
  }
  const utils = render(
    <NotificationProvider>
      <Capture />
      {children}
    </NotificationProvider>,
  );
  const api = () => {
    if (!ref.current) throw new Error('notifications not mounted');
    return ref.current;
  };
  return { ...utils, api };
}

function region() {
  return screen.getByRole('region', { name: 'Notifications' });
}

describe('NotificationProvider', () => {
  it('keeps the toast() shorthand: title-only, default tone maps to info', () => {
    const { api } = renderWithApi();
    act(() => api().toast('Saved bucket policy', 'success'));
    act(() => api().toast('Heads up'));

    const cards = within(region()).getAllByRole('status');
    expect(cards.map((c) => c.textContent)).toEqual([
      expect.stringContaining('Saved bucket policy'),
      expect.stringContaining('Heads up'),
    ]);
  });

  it('announces errors assertively and shows detail and action', () => {
    const onRetry = vi.fn();
    const { api } = renderWithApi();
    act(() =>
      api().notify({
        tone: 'error',
        title: 'Failed to delete bucket',
        detail: 'Bucket is not empty.',
        action: { label: 'Retry', onClick: onRetry },
      }),
    );

    const alert = within(region()).getByRole('alert');
    expect(alert).toHaveTextContent('Failed to delete bucket');
    expect(alert).toHaveTextContent('Bucket is not empty.');
    fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
    expect(onRetry).toHaveBeenCalledOnce();
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('dismisses when the countdown animation ends', () => {
    const { api } = renderWithApi();
    act(() => api().toast('Copied'));
    // jsdom has no AnimationEvent, so React listens for the vendor-prefixed name there.
    const timer = screen.getByTestId('notify-timer');
    fireEvent.animationEnd(timer);
    fireEvent(timer, new Event('webkitAnimationEnd', { bubbles: true }));
    expect(within(region()).queryByRole('status')).not.toBeInTheDocument();
  });

  it('dedups by key: identical repeats count up, a changed message replaces in place', () => {
    const { api } = renderWithApi();
    const failure: NotifyInput = { key: 'upload', tone: 'error', title: 'Upload failed' };
    act(() => api().notify(failure));
    act(() => api().notify(failure));

    expect(within(region()).getAllByRole('alert')).toHaveLength(1);
    expect(screen.getByText('×2')).toBeInTheDocument();

    act(() => api().notify({ key: 'upload', tone: 'success', title: 'Upload finished' }));
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(region()).getByRole('status')).toHaveTextContent('Upload finished');
    expect(screen.queryByText(/^×/)).not.toBeInTheDocument();
  });

  it('caps the stack and evicts the oldest non-persistent notification first', () => {
    const { api } = renderWithApi();
    act(() => api().notify({ tone: 'error', title: 'Pinned', persist: true }));
    for (let i = 1; i <= MAX_VISIBLE_NOTIFICATIONS; i += 1) {
      act(() => api().toast(`Item ${i}`));
    }

    const titles = Array.from(region().querySelectorAll('[role="status"], [role="alert"]')).map(
      (c) => c.textContent ?? '',
    );
    expect(titles).toHaveLength(MAX_VISIBLE_NOTIFICATIONS);
    expect(titles[0]).toContain('Pinned');
    expect(titles.some((title) => title.includes('Item 1'))).toBe(false);
    // A persistent notification has no countdown.
    expect(screen.getAllByTestId('notify-timer')).toHaveLength(MAX_VISIBLE_NOTIFICATIONS - 1);
  });

  it('dismisses by key and clears everything with Dismiss all', () => {
    const { api } = renderWithApi();
    act(() => api().notify({ key: 'sync', tone: 'error', title: 'Lost', persist: true }));
    act(() => api().toast('Other'));
    act(() => api().dismiss('sync'));
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();

    act(() => api().toast('Another'));
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss all' }));
    expect(within(region()).queryByRole('status')).not.toBeInTheDocument();
  });
});

describe('notification dock', () => {
  function Reporter({ footprint }: { footprint: DockFootprint }) {
    useDockFootprint(footprint);
    return null;
  }

  it('stacks above the Pilot launcher and beside the open panel', () => {
    const { rerender } = render(
      <NotificationProvider>
        <Reporter footprint="launcher" />
      </NotificationProvider>,
    );
    expect(region()).toHaveAttribute('data-dock', 'launcher');
    expect(region()).toHaveClass('bottom-18');

    rerender(
      <NotificationProvider>
        <Reporter footprint="panel" />
      </NotificationProvider>,
    );
    expect(region()).toHaveAttribute('data-dock', 'panel');
    expect(region().className).toContain('lg:right-[calc(392px+1.5rem)]');

    rerender(<NotificationProvider>{null}</NotificationProvider>);
    expect(region()).toHaveAttribute('data-dock', 'none');
    expect(region()).toHaveClass('bottom-4');
  });

  it('is a no-op outside the provider', () => {
    expect(() => render(<Reporter footprint="launcher" />)).not.toThrow();
  });
});

describe('useSyncNotifications', () => {
  const LIVE: SyncState = { status: 'live', updatedAt: 1, error: null };
  const LOADING: SyncState = { status: 'loading', updatedAt: null, error: null };
  const errorSync = (updatedAt: number | null): SyncState => ({
    status: 'error',
    updatedAt,
    error: new ApiError(503),
  });

  function Harness({ sync, onRetry }: { sync: SyncState; onRetry: () => void }) {
    useSyncNotifications(sync, onRetry);
    return null;
  }

  function mount(initial: SyncState, onRetry = vi.fn()) {
    const view = render(
      <NotificationProvider>
        <Harness sync={initial} onRetry={onRetry} />
      </NotificationProvider>,
    );
    const update = (sync: SyncState) =>
      view.rerender(
        <NotificationProvider>
          <Harness sync={sync} onRetry={onRetry} />
        </NotificationProvider>,
      );
    return { update, onRetry };
  }

  it('raises a persistent error when a live connection drops and replaces it on recovery', () => {
    const { update, onRetry } = mount(LIVE);
    update(errorSync(1));

    const alert = within(region()).getByRole('alert');
    expect(alert).toHaveTextContent('Lost connection to the cluster');
    expect(alert).toHaveTextContent('The service is busy or temporarily unavailable.');
    expect(screen.queryByTestId('notify-timer')).not.toBeInTheDocument();
    fireEvent.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(onRetry).toHaveBeenCalledOnce();

    update(LIVE);
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(region()).getByRole('status')).toHaveTextContent('Connection to the cluster restored');
  });

  it('leaves a failed first load to the inline error state', () => {
    const { update } = mount(LOADING);
    update(errorSync(null));
    update(LIVE);
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(region()).queryByRole('status')).not.toBeInTheDocument();
  });

  it('drops the lost-connection notice when the workspace resets', () => {
    const { update } = mount(LIVE);
    update(errorSync(1));
    update(LOADING);
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
  });
});
