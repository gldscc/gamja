import type { AdminPage, NavPage, UserPage, WorkspaceKind } from '@/components/layout/ConsoleShell';

export const ADMIN_PAGES: readonly AdminPage[] = [
  'overview',
  'topology',
  'data',
  'automation',
  'security',
];

export const USER_PAGES: readonly UserPage[] = [
  'buckets',
  'tables',
  'files',
  'registry',
  'volumes',
  'webhooks',
  'credentials',
];

export const PAGE_TITLES: Record<NavPage, string> = {
  overview: 'Overview',
  topology: 'Topology',
  data: 'Data',
  automation: 'Automation',
  security: 'Security',
  buckets: 'Buckets',
  tables: 'Tables & Vector',
  files: 'File shares',
  registry: 'Registry',
  volumes: 'Block volumes',
  webhooks: 'Webhooks & CDC',
  credentials: 'Credentials',
};

export function resolveWorkspace(workspace: WorkspaceKind, isAdmin: boolean): WorkspaceKind {
  return workspace === 'admin' && isAdmin ? 'admin' : 'user';
}

export function getPageTitle(page: NavPage): string {
  return PAGE_TITLES[page] ?? 'Gamja';
}

export function formatHashRoute(workspace: WorkspaceKind, page: NavPage): string {
  return workspace === 'admin' ? `#/admin/${page}` : `#/${page}`;
}

export function parseHashRoute(isAdmin: boolean): { workspace: WorkspaceKind; page: NavPage } {
  const raw = (typeof window !== 'undefined' ? window.location.hash : '')
    .replace(/^#\/?/, '')
    .split('?')[0]
    .replace(/\/+$/, '')
    .toLowerCase();

  if (raw.startsWith('admin/')) {
    const sub = raw.slice(6) as AdminPage;
    if (isAdmin && ADMIN_PAGES.includes(sub)) {
      return { workspace: 'admin', page: sub };
    }
  }
  if (isAdmin && ADMIN_PAGES.includes(raw as AdminPage)) {
    return { workspace: 'admin', page: raw as AdminPage };
  }
  if (raw.startsWith('user/')) {
    const sub = raw.slice(5);
    if (sub === 'account') {
      return { workspace: 'user', page: 'credentials' };
    }
    if (USER_PAGES.includes(sub as UserPage)) {
      return { workspace: 'user', page: sub as UserPage };
    }
  }
  if (raw === 'user') {
    return { workspace: 'user', page: 'buckets' };
  }
  if (raw === 'account') {
    return { workspace: 'user', page: 'credentials' };
  }
  if (USER_PAGES.includes(raw as UserPage)) {
    return { workspace: 'user', page: raw as UserPage };
  }
  return isAdmin
    ? { workspace: 'admin', page: 'overview' }
    : { workspace: 'user', page: 'buckets' };
}
