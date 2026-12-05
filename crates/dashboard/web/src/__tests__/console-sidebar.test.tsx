import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ConsoleSidebar, type ConsoleSidebarProps } from '@/components/layout/ConsoleSidebar';
import { ADMIN_SESSION } from './fixtures';

function renderSidebar(overrides: Partial<ConsoleSidebarProps> = {}) {
  const props: ConsoleSidebarProps = {
    session: ADMIN_SESSION,
    workspace: 'admin',
    activePage: 'overview',
    locale: 'en',
    brandSrc: '/brand.svg',
    onBrandError: vi.fn(),
    onNavigate: vi.fn(),
    onWorkspaceChange: vi.fn(),
    onLocaleChange: vi.fn(),
    onSignOut: vi.fn(),
    ...overrides,
  };
  render(<ConsoleSidebar {...props} />);
  return props;
}

describe('ConsoleSidebar', () => {
  it('switches workspace with the segmented control', async () => {
    const user = userEvent.setup();
    const props = renderSidebar();
    const group = screen.getByRole('radiogroup', { name: 'Workspace' });

    await user.click(within(group).getByRole('radio', { name: 'Admin' }));
    expect(props.onWorkspaceChange).not.toHaveBeenCalled();
    await user.click(within(group).getByRole('radio', { name: 'User' }));
    expect(props.onWorkspaceChange).toHaveBeenCalledWith('user');
  });

  it('hides the workspace switch for non-admins', () => {
    renderSidebar({ session: { ...ADMIN_SESSION, is_admin: false }, workspace: 'user', activePage: 'buckets' });
    expect(screen.queryByRole('radiogroup', { name: 'Workspace' })).not.toBeInTheDocument();
  });

  it('changes language and signs out from the account menu', async () => {
    const user = userEvent.setup();
    const props = renderSidebar();

    await user.click(screen.getByRole('button', { name: 'Account menu' }));
    await user.click(await screen.findByRole('menuitemradio', { name: '한국어' }));
    expect(props.onLocaleChange).toHaveBeenCalledWith('ko');

    await user.click(screen.getByRole('button', { name: 'Account menu' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
    expect(props.onSignOut).toHaveBeenCalledOnce();
  });
});
