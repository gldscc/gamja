import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App, parseHashRoute } from '@/App';
import * as api from '@/lib/api';
import {
  ADMIN_SESSION,
  CONFIGURED_AUTOPILOT_STATUS,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
} from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSession: vi.fn(),
    getAuthStatus: vi.fn(),
    getClusterSnapshot: vi.fn(),
    getOpsTelemetry: vi.fn(),
    getAutopilotStatus: vi.fn(),
    getSnapshot: vi.fn(),
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getUserTables: vi.fn(),
    getShares: vi.fn(),
    getRegistry: vi.fn(),
    getUserVolumes: vi.fn(),
  };
});

function nonEmptyHeadStyles(): HTMLStyleElement[] {
  return Array.from(document.head.querySelectorAll('style')).filter(
    (el) => (el.textContent ?? '').trim().length > 0 || (el.sheet?.cssRules?.length ?? 0) > 0,
  );
}

describe('Hash routing (#/user/*, #/account) & PilotWidget unmounting', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.location.hash = '#/admin/overview';
    document.head.querySelectorAll('style').forEach((el) => el.remove());

    vi.mocked(api.getSession).mockResolvedValue(ADMIN_SESSION);
    vi.mocked(api.getAuthStatus).mockResolvedValue({
      rbac_configured: true,
      rbac_scopes: ['admin'],
      rbac_revision: 'r1',
      oidc_configured: false,
      oidc_issuer: null,
      saml_configured: false,
      saml_label: null,
      saml_entity_id: null,
      scim_configured: false,
      local_admin_initialized: true,
      local_admin_disabled: false,
    });
    vi.mocked(api.getClusterSnapshot).mockResolvedValue(FULL_CLUSTER_SNAPSHOT);
    vi.mocked(api.getOpsTelemetry).mockResolvedValue(FULL_TELEMETRY);
    vi.mocked(api.getAutopilotStatus).mockResolvedValue(CONFIGURED_AUTOPILOT_STATUS);
    vi.mocked(api.getSnapshot).mockRejectedValue(new Error('not needed'));
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [],
      s3_endpoint: 'https://s3.gamja.local',
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [] });
    vi.mocked(api.getShares).mockResolvedValue({ shares: [] });
    vi.mocked(api.getRegistry).mockResolvedValue({ configured: false, items: [] });
    vi.mocked(api.getUserVolumes).mockResolvedValue({ volumes: [] });
  });

  it('parses #/user/* and #/account routes accurately', () => {
    window.location.hash = '#/user/buckets';
    expect(parseHashRoute(true)).toEqual({ workspace: 'user', page: 'buckets' });

    window.location.hash = '#/user/account';
    expect(parseHashRoute(true)).toEqual({ workspace: 'user', page: 'credentials' });

    window.location.hash = '#/account';
    expect(parseHashRoute(false)).toEqual({ workspace: 'user', page: 'credentials' });

    window.location.hash = '#/user/webhooks';
    expect(parseHashRoute(true)).toEqual({ workspace: 'user', page: 'webhooks' });

    window.location.hash = '#/admin/topology';
    expect(parseHashRoute(true)).toEqual({ workspace: 'admin', page: 'topology' });
  });

  it('switches to user/buckets on #/user/buckets hashchange, updates h1, and unmounts PilotWidget', async () => {
    render(<App />);

    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Open Pilot' })).toBeInTheDocument();

    act(() => {
      window.location.hash = '#/user/buckets';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 1, name: 'Buckets' })).toBeInTheDocument();
    });
    expect(await screen.findByText('ml-data')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Open Pilot' })).toBeNull();
    expect(screen.queryByRole('region', { name: /AI Ops/i })).toBeNull();
  });

  it('switches workspace via the sidebar switch without injecting <style> tags (strict CSP)', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Open Pilot' })).toBeInTheDocument();

    const workspace = screen.getByRole('radiogroup', { name: 'Workspace' });
    expect(within(workspace).getByRole('radio', { name: 'Admin' })).toHaveAttribute('aria-checked', 'true');

    // The account menu holds language and sign-out; opening it must not inject styles either.
    // Vitest 5 / jsdom 31 may insert an empty <style type="text/css"></style> harness element;
    // strict CSP prohibits runtime CSS rule/style text injection (e.g. react-style-singleton).
    await user.click(screen.getByRole('button', { name: 'Account menu' }));
    expect(await screen.findByRole('menuitemradio', { name: 'English' })).toHaveAttribute('aria-checked', 'true');
    expect(nonEmptyHeadStyles()).toHaveLength(0);
    await user.keyboard('{Escape}');

    await user.click(within(workspace).getByRole('radio', { name: 'User' }));

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 1, name: 'Buckets' })).toBeInTheDocument();
    });
    expect(await screen.findByText('ml-data')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Open Pilot' })).toBeNull();
    expect(nonEmptyHeadStyles()).toHaveLength(0);
  });
});
