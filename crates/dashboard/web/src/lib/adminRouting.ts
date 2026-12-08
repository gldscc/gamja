import type { AdminPage } from '@/components/layout/consoleNav';

export const ADMIN_PAGES: readonly AdminPage[] = [
  'overview',
  'topology',
  'data',
  'automation',
  'security',
];

const ADMIN_PAGE_TITLES: Record<AdminPage, string> = {
  overview: 'Overview',
  topology: 'Topology',
  data: 'Data',
  automation: 'Automation',
  security: 'Security',
};

export function getAdminPageTitle(page: AdminPage): string {
  return ADMIN_PAGE_TITLES[page] ?? 'Gamja';
}

export function formatAdminHashRoute(page: AdminPage): string {
  return `#/admin/${page}`;
}

/**
 * Parses an Admin Console hash route.
 * Returns `'overview'` for an empty hash, the matched `AdminPage` for `#/admin/<page>` or `#/<page>`,
 * or `null` when a non-empty hash does not belong to the Admin Console (e.g. a legacy deep link
 * intended for the User Portal).
 */
export function parseAdminHashRoute(
  hash: string = typeof window !== 'undefined' ? window.location.hash : '',
): AdminPage | null {
  const raw = hash
    .replace(/^#\/?/, '')
    .split('?')[0]
    .replace(/\/+$/, '')
    .toLowerCase();

  if (!raw) {
    return 'overview';
  }
  if (raw.startsWith('admin/')) {
    const sub = raw.slice(6) as AdminPage;
    if (ADMIN_PAGES.includes(sub)) {
      return sub;
    }
    return 'overview';
  }
  if (ADMIN_PAGES.includes(raw as AdminPage)) {
    return raw as AdminPage;
  }
  return null;
}
