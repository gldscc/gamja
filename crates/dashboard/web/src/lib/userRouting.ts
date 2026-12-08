import type { UserPage } from '@/components/layout/consoleNav';

export const USER_PAGES: readonly UserPage[] = [
  'buckets',
  'tables',
  'files',
  'registry',
  'volumes',
  'webhooks',
  'credentials',
];

const USER_PAGE_TITLES: Record<UserPage, string> = {
  buckets: 'Buckets',
  tables: 'Tables & Vector',
  files: 'File shares',
  registry: 'Registry',
  volumes: 'Block volumes',
  webhooks: 'Webhooks & CDC',
  credentials: 'Credentials',
};

export function getUserPageTitle(page: UserPage): string {
  return USER_PAGE_TITLES[page] ?? 'Gamja';
}

export function formatUserHashRoute(page: UserPage): string {
  return `#/${page}`;
}

export function parseUserHashRoute(
  hash: string = typeof window !== 'undefined' ? window.location.hash : '',
): UserPage {
  const raw = hash
    .replace(/^#\/?/, '')
    .split('?')[0]
    .replace(/\/+$/, '')
    .toLowerCase();

  if (raw.startsWith('user/')) {
    const sub = raw.slice(5);
    if (sub === 'account') {
      return 'credentials';
    }
    if (USER_PAGES.includes(sub as UserPage)) {
      return sub as UserPage;
    }
  }
  if (raw === 'user') {
    return 'buckets';
  }
  if (raw === 'account') {
    return 'credentials';
  }
  if (USER_PAGES.includes(raw as UserPage)) {
    return raw as UserPage;
  }
  return 'buckets';
}
