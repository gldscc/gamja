import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { TableStateRow } from '@/components/shared/state';
import { Table, TableBody } from '@/components/ui/table';
import { ApiError } from '@/lib/api';

function renderInTable(row: React.ReactNode) {
  return render(
    <Table>
      <TableBody>{row}</TableBody>
    </Table>,
  );
}

describe('TableEmptyRow and TableStateRow canonical presentation', () => {
  it('renders identical loading row shell and skeleton across both public entry points', () => {
    const emptyRow = renderInTable(<TableEmptyRow colSpan={4} message="No buckets." loading />);
    const emptyHtml = emptyRow.container.querySelector('tbody')?.innerHTML;
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(emptyRow.container.querySelector('td')).toHaveAttribute('colspan', '4');
    emptyRow.unmount();

    const stateRow = renderInTable(
      <TableStateRow colSpan={4} subject="Buckets" loading error={null} emptyMessage="No buckets." />,
    );
    const stateHtml = stateRow.container.querySelector('tbody')?.innerHTML;
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(stateHtml).toBe(emptyHtml);
  });

  it('renders identical empty row shell with optional action across both public entry points', () => {
    const onCreate = vi.fn();
    const action = (
      <button type="button" onClick={onCreate}>
        Create bucket
      </button>
    );

    const emptyRow = renderInTable(<TableEmptyRow colSpan={5} message="No buckets yet." action={action} />);
    const emptyHtml = emptyRow.container.querySelector('tbody')?.innerHTML;
    expect(screen.getByText('No buckets yet.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Create bucket' }));
    expect(onCreate).toHaveBeenCalledTimes(1);
    emptyRow.unmount();

    const stateRow = renderInTable(
      <TableStateRow
        colSpan={5}
        subject="Buckets"
        loading={false}
        error={null}
        emptyMessage="No buckets yet."
        emptyAction={action}
      />,
    );
    const stateHtml = stateRow.container.querySelector('tbody')?.innerHTML;
    expect(stateHtml).toBe(emptyHtml);
    fireEvent.click(screen.getByRole('button', { name: 'Create bucket' }));
    expect(onCreate).toHaveBeenCalledTimes(2);
  });

  it('hides the optional empty action while loading', () => {
    renderInTable(
      <TableEmptyRow
        colSpan={3}
        message="No buckets yet."
        loading
        action={<button type="button">Create bucket</button>}
      />,
    );
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Create bucket' })).not.toBeInTheDocument();
    expect(screen.queryByText('No buckets yet.')).not.toBeInTheDocument();
  });

  it('keeps error and retry state distinct from empty and suppresses empty action on error', () => {
    const onRetry = vi.fn();
    const { rerender } = renderInTable(
      <TableStateRow
        colSpan={4}
        subject="Buckets"
        loading={false}
        error={new ApiError(503)}
        emptyMessage="No buckets yet."
        emptyAction={<button type="button">Create bucket</button>}
        onRetry={onRetry}
      />,
    );

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Could not load Buckets');
    expect(screen.queryByText('No buckets yet.')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Create bucket' })).not.toBeInTheDocument();

    const retryBtn = screen.getByRole('button', { name: /Try again/ });
    expect(retryBtn).toBeEnabled();
    fireEvent.click(retryBtn);
    expect(onRetry).toHaveBeenCalledTimes(1);

    rerender(
      <Table>
        <TableBody>
          <TableStateRow
            colSpan={4}
            subject="Buckets"
            loading
            error={new ApiError(503)}
            emptyMessage="No buckets yet."
            emptyAction={<button type="button">Create bucket</button>}
            onRetry={onRetry}
          />
        </TableBody>
      </Table>,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('Could not load Buckets');
    expect(screen.getByRole('button', { name: /Try again/ })).toBeDisabled();
  });
});
