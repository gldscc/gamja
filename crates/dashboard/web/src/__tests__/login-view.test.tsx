import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { LoginView } from '@/components/auth/LoginView';
import type { AuthStatus } from '@/lib/types';

function status(overrides: Partial<AuthStatus>): AuthStatus {
  return {
    rbac_configured: false,
    rbac_scopes: [],
    rbac_revision: null,
    oidc_configured: false,
    oidc_issuer: null,
    saml_configured: false,
    saml_label: null,
    saml_entity_id: null,
    scim_configured: false,
    local_admin_initialized: true,
    local_admin_disabled: false,
    ...overrides,
  };
}

function renderLogin(authStatus: AuthStatus, locale: 'en' | 'ko' = 'en') {
  return render(
    <LoginView
      authStatus={authStatus}
      locale={locale}
      onLocaleChange={vi.fn()}
      onLoginSuccess={vi.fn()}
    />,
  );
}

describe('LoginView local sign-in', () => {
  it('shows the admin password form directly when no SSO is configured', () => {
    renderLogin(status({}));
    expect(screen.getByText('Admin account (admin)')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Local sign-in' })).toBeNull();
    expect(screen.queryByRole('textbox')).toBeNull();
  });

  it('keeps the form behind a "Local sign-in" disclosure when SSO is configured', async () => {
    const user = userEvent.setup();
    renderLogin(status({ oidc_configured: true }), 'ko');
    expect(screen.getByRole('link', { name: 'OIDC SSO 로그인' })).toBeInTheDocument();
    expect(screen.queryByLabelText('비밀번호')).toBeNull();

    const toggle = screen.getByRole('button', { name: '로컬 로그인' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await user.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('관리자(admin) 계정')).toBeInTheDocument();
    expect(screen.getByLabelText('비밀번호')).toHaveFocus();
  });

  it('offers no local link when the local admin is disabled', () => {
    renderLogin(status({ saml_configured: true, local_admin_disabled: true }));
    expect(screen.queryByRole('button', { name: 'Local sign-in' })).toBeNull();
    expect(screen.queryByLabelText('Password')).toBeNull();
  });
});
