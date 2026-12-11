import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import { useEffect, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { ResourceView, TableStateRow } from '@/components/shared/state';
import { Table, TableBody } from '@/components/ui/table';
import { useResource, type Resource } from '@/hooks/useResource';
import { ApiError, classifyLoadError, settle } from '@/lib/api';

function resource<T>(overrides: Partial<Resource<T>>): Resource<T> {
  return {
    scope: {
      isCurrent: vi.fn().mockReturnValue(true),
      invalidate: vi.fn().mockResolvedValue(undefined),
    },
    status: 'ready',
    data: undefined,
    error: null,
    updatedAt: null,
    refreshing: false,
    reload: vi.fn().mockResolvedValue(undefined),
    mutate: vi.fn(),
    ...overrides,
  };
}

function renderView(res: Resource<string[]>) {
  return render(
    <ResourceView
      resource={res}
      subject="Hooks"
      isEmpty={(rows) => rows.length === 0}
      empty={{ title: 'No hooks yet.' }}
    >
      {(rows) => (
        <ul>
          {rows.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      )}
    </ResourceView>,
  );
}

describe('useResource scope identity', () => {
  it('retains same-key data on refresh, but isolates A -> B -> A loads and old callbacks', async () => {
    let resolveOldA!: (rows: string[]) => void;
    let resolveB!: (rows: string[]) => void;
    let resolveNewA!: (rows: string[]) => void;
    const load = vi
      .fn<() => Promise<string[]>>()
      .mockResolvedValueOnce(['old A'])
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveOldA = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveB = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveNewA = resolve;
          }),
      );
    const { result, rerender } = renderHook(
      ({ key, signal }) => useResource(load, [signal], { key }),
      { initialProps: { key: 'A', signal: 0 } },
    );
    await waitFor(() => expect(result.current.data).toEqual(['old A']));
    const { scope: oldScope, reload: oldReload, mutate: oldMutate } = result.current;
    expect(oldScope.isCurrent()).toBe(true);

    rerender({ key: 'A', signal: 1 });
    expect(result.current.data).toEqual(['old A']);
    expect(result.current.refreshing).toBe(true);

    rerender({ key: 'B', signal: 1 });
    expect(result.current).toMatchObject({
      status: 'loading',
      data: undefined,
      error: null,
      updatedAt: null,
      refreshing: true,
    });
    rerender({ key: 'A', signal: 1 });
    expect(result.current.data).toBeUndefined();
    expect(oldScope.isCurrent()).toBe(false);
    expect(result.current.scope.isCurrent()).toBe(true);
    await act(async () => {
      oldMutate(() => ['old local update']);
      await oldReload();
      resolveOldA(['late old A']);
      resolveB(['late B']);
    });
    expect(load).toHaveBeenCalledTimes(4);
    expect(result.current).toMatchObject({ status: 'loading', data: undefined, refreshing: true });

    await act(async () => resolveNewA(['new A']));
    expect(result.current).toMatchObject({
      status: 'ready',
      data: ['new A'],
      error: null,
      refreshing: false,
    });
  });
});

describe('ResourceView', () => {
  it('shows a skeleton while the first load is in flight', () => {
    renderView(resource({ status: 'loading', refreshing: true }));
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
  });

  it('shows a persistent, retryable error panel when the first load fails', () => {
    const res = resource<string[]>({ status: 'error', error: new ApiError(403) });
    renderView(res);

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Could not load Hooks');
    expect(alert).toHaveTextContent('Your account does not have permission to view this.');
    fireEvent.click(screen.getByRole('button', { name: /Try again/ }));
    expect(res.reload).toHaveBeenCalledTimes(1);
  });

  it.each([
    { label: 'without className', className: undefined },
    { label: 'with className', className: 'space-y-3' },
  ])(
    'keeps usable content mounted through refresh failure and recovery ($label)',
    ({ className }) => {
      const mounted = vi.fn();
      const unmounted = vi.fn();

      function Draft({ initialValue }: { initialValue: string }) {
        const [value, setValue] = useState(initialValue);
        useEffect(() => {
          mounted();
          return () => unmounted();
        }, []);
        return (
          <input
            aria-label="Hook draft"
            value={value}
            onChange={(event) => setValue(event.target.value)}
          />
        );
      }

      const ready = resource({ data: ['hook-a'], updatedAt: 1 });
      const stale = { ...ready, status: 'error' as const, error: new ApiError(503) };

      function view(res: Resource<string[]>) {
        return (
          <ResourceView resource={res} subject="Hooks" className={className}>
            {(rows) => <Draft initialValue={rows[0]} />}
          </ResourceView>
        );
      }

      const { container, rerender, unmount } = render(view(ready));
      const input = screen.getByRole('textbox', { name: 'Hook draft' });
      if (className) {
        expect(input.parentElement).toHaveClass(className);
      } else {
        expect(input.parentElement).toBe(container);
      }
      fireEvent.change(input, { target: { value: 'unsaved draft' } });
      expect(input).toHaveValue('unsaved draft');
      expect(screen.queryByRole('status')).not.toBeInTheDocument();

      rerender(view({ ...ready, refreshing: true }));
      expect(screen.getByRole('textbox')).toBe(input);

      rerender(view(stale));
      expect(screen.getByRole('status')).toHaveTextContent(/Hooks could not be refreshed/);
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(screen.getByRole('textbox')).toBe(input);
      expect(input).toHaveValue('unsaved draft');
      expect(mounted).toHaveBeenCalledTimes(1);
      expect(unmounted).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole('button', { name: /Try again/ }));
      expect(ready.reload).toHaveBeenCalledTimes(1);

      rerender(view({ ...stale, refreshing: true }));
      expect(screen.getByRole('button', { name: /Try again/ })).toBeDisabled();
      fireEvent.change(input, { target: { value: 'edited while stale' } });

      rerender(view(ready));
      expect(screen.queryByRole('status')).not.toBeInTheDocument();
      expect(screen.getByRole('textbox')).toBe(input);
      expect(input).toHaveValue('edited while stale');
      expect(mounted).toHaveBeenCalledTimes(1);
      expect(unmounted).not.toHaveBeenCalled();
      unmount();
      expect(unmounted).toHaveBeenCalledTimes(1);
    },
  );

  it('renders custom loading content when there is no data', () => {
    const children = vi.fn();
    render(
      <ResourceView
        resource={resource<string[]>({ status: 'loading', refreshing: true })}
        subject="Hooks"
        loading={<p>Loading hooks...</p>}
        className="space-y-3"
      >
        {children}
      </ResourceView>,
    );
    expect(screen.getByText('Loading hooks...').parentElement).toHaveClass('space-y-3');
    expect(children).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('keeps an explicit empty result distinct from a load failure across refreshes', () => {
    const ready = resource<string[]>({ data: [], updatedAt: 1 });
    const children = vi.fn();

    function view(res: Resource<string[]>) {
      return (
        <ResourceView
          resource={res}
          subject="Hooks"
          isEmpty={(rows) => rows.length === 0}
          empty={{ title: 'No hooks yet.' }}
        >
          {children}
        </ResourceView>
      );
    }

    const { rerender } = render(view(ready));
    expect(screen.getByText('No hooks yet.')).toBeInTheDocument();
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    rerender(view({ ...ready, status: 'error', error: new ApiError(503) }));
    expect(screen.getByText('No hooks yet.')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(/Hooks could not be refreshed/);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    rerender(view(ready));
    expect(screen.getByText('No hooks yet.')).toBeInTheDocument();
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
    expect(children).not.toHaveBeenCalled();
  });

  it('renders the data when ready', () => {
    renderView(resource({ data: ['hook-a', 'hook-b'] }));
    expect(screen.getAllByRole('listitem')).toHaveLength(2);
  });
});

describe('TableStateRow', () => {
  function renderRow(props: Partial<React.ComponentProps<typeof TableStateRow>>) {
    return render(
      <Table>
        <TableBody>
          <TableStateRow
            colSpan={3}
            subject="Buckets"
            loading={false}
            error={null}
            emptyMessage="No accessible buckets found."
            {...props}
          />
        </TableBody>
      </Table>,
    );
  }

  it('renders loading, error and empty as distinct states', () => {
    const { unmount } = renderRow({ loading: true });
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    unmount();

    const onRetry = vi.fn();
    const errored = renderRow({ error: new TypeError('Failed to fetch'), onRetry });
    expect(screen.getByRole('alert')).toHaveTextContent('Could not load Buckets');
    fireEvent.click(screen.getByRole('button', { name: /Try again/ }));
    expect(onRetry).toHaveBeenCalledTimes(1);
    errored.unmount();

    renderRow({});
    expect(screen.getByText('No accessible buckets found.')).toBeInTheDocument();
  });
});

describe('load error helpers', () => {
  it('classifies errors by the shared HTTP status taxonomy', () => {
    expect(classifyLoadError(new ApiError(401))).toBe('unauthorized');
    expect(classifyLoadError(new ApiError(403))).toBe('forbidden');
    expect(classifyLoadError(new ApiError(404))).toBe('not_found');
    expect(classifyLoadError(new ApiError(429))).toBe('unavailable');
    expect(classifyLoadError(new ApiError(503))).toBe('unavailable');
    expect(classifyLoadError(new ApiError(500))).toBe('server');
    expect(classifyLoadError(new TypeError('Failed to fetch'))).toBe('network');
    expect(classifyLoadError(new Error('x'))).toBe('unknown');
  });

  it('settle keeps the failure as a value', async () => {
    await expect(settle(Promise.resolve(1))).resolves.toEqual({ ok: true, value: 1 });
    const failed = await settle(Promise.reject(new ApiError(500)));
    expect(failed.ok).toBe(false);
    expect(!failed.ok && failed.error).toBeInstanceOf(ApiError);
  });
});
