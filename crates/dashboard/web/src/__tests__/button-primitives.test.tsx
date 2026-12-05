import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Pencil, Plus, Trash2 } from 'lucide-react';
import { describe, expect, it, vi } from 'vitest';
import { RowActions } from '@/components/shared/RowActions';
import { Button } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';

describe('Button primitives', () => {
  it('keeps the label while loading and blocks clicks', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    const { rerender } = render(
      <Button icon={Plus} onClick={onClick}>
        Save
      </Button>,
    );
    const button = screen.getByRole('button', { name: 'Save' });
    expect(button).not.toHaveAttribute('aria-busy');
    await user.click(button);
    expect(onClick).toHaveBeenCalledOnce();

    rerender(
      <Button icon={Plus} loading onClick={onClick}>
        Save
      </Button>,
    );
    expect(button).toHaveAttribute('aria-busy', 'true');
    expect(button).toBeDisabled();
    expect(button).toHaveTextContent('Save');
    expect(button.querySelector('.animate-spin')).not.toBeNull();
  });

  it('names icon-only actions and shows their tooltip on focus', async () => {
    const user = userEvent.setup();
    render(<IconButton icon={Trash2} label="Delete" aria-label="Delete bucket logs" />);
    const button = screen.getByRole('button', { name: 'Delete bucket logs' });
    await user.tab();
    expect(button).toHaveFocus();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Delete');
  });

  it('shows inline row actions as icons and the rest behind the More menu', async () => {
    const user = userEvent.setup();
    const onEdit = vi.fn();
    const onDelete = vi.fn();
    render(
      <RowActions
        rowLabel="logs"
        inline={[{ label: 'Edit', icon: Pencil, onClick: onEdit }]}
        menu={[{ label: 'Delete', ariaLabel: 'Delete bucket logs', icon: Trash2, danger: true, onClick: onDelete }]}
      />,
    );

    await user.click(screen.getByRole('button', { name: 'Edit' }));
    expect(onEdit).toHaveBeenCalledOnce();
    expect(screen.queryByRole('menuitem')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'More actions: logs' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete bucket logs' }));
    expect(onDelete).toHaveBeenCalledOnce();
  });
});
