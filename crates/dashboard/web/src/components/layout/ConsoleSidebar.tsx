import { LogOut } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { t } from '@/lib/i18n';
import type { Locale, Session } from '@/lib/types';
import { cn } from '@/lib/utils';
import {
  ADMIN_NAV_ITEMS,
  USER_NAV_ITEMS,
  type NavPage,
  type WorkspaceKind,
} from './consoleNav';

export interface ConsoleSidebarProps {
  session: Session;
  workspace: WorkspaceKind;
  activePage: NavPage;
  locale: Locale;
  brandSrc: string;
  onBrandError: () => void;
  onNavigate: (page: NavPage) => void;
  onWorkspaceChange: (workspace: WorkspaceKind) => void;
  onLocaleChange: (locale: Locale) => void;
  onSignOut: () => void;
}

export function ConsoleSidebar({
  session,
  workspace,
  activePage,
  locale,
  brandSrc,
  onBrandError,
  onNavigate,
  onWorkspaceChange,
  onLocaleChange,
  onSignOut,
}: ConsoleSidebarProps) {
  const navItems = workspace === 'admin' && session.is_admin ? ADMIN_NAV_ITEMS : USER_NAV_ITEMS;
  const displayName = session.viewer_range?.display_name || session.principal || 'Account';
  const avatarChar = (displayName.trim()[0] || 'A').toUpperCase();
  const roleLabel = session.role || (session.is_admin ? 'Admin' : 'User');

  return (
    <div className="flex h-full flex-col bg-[#151515] text-[#f5f5f5]">
      <div className="flex h-14 shrink-0 items-center border-b border-[#222222] px-4">
        <button
          type="button"
          onClick={() =>
            onNavigate(workspace === 'admin' && session.is_admin ? 'overview' : 'buckets')
          }
          aria-label="Gamja home"
          className="inline-flex items-center rounded-md focus-visible:outline-[#f5f5f5]"
        >
          <img
            src={brandSrc}
            alt="Gamja"
            className="h-6 w-auto"
            onError={onBrandError}
          />
        </button>
      </div>

      <nav aria-label="Primary navigation" className="flex-1 overflow-y-auto px-3 py-4">
        <div className="mb-2 px-2.5 text-[10px] font-semibold tracking-wider text-[#b3b3b3] uppercase">
          {workspace === 'admin' && session.is_admin
            ? t('space.admin', undefined, locale)
            : t('space.user', undefined, locale)}
        </div>
        <ul className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => onNavigate(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] font-medium transition-gamja-fast focus-visible:outline-[#f5f5f5]',
                    active
                      ? 'bg-[#2c2c2c] text-[#f5f5f5]'
                      : 'text-[#d4d4d4] hover:bg-[#222222] hover:text-[#f5f5f5]',
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">
                    {item.labelKey ? t(item.labelKey, item.label, locale) : item.label}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>

      <div className="shrink-0 space-y-3 border-t border-[#222222] p-3">
        <div className="space-y-2">
          <div className="space-y-1">
            <span className="block px-1 text-[10px] font-semibold tracking-wider text-[#b3b3b3] uppercase">
              Workspace
            </span>
            <Select
              tone="obsidian"
              value={workspace === 'admin' && session.is_admin ? 'admin' : 'user'}
              onValueChange={(value) => {
                if (value === 'admin' && session.is_admin) {
                  onWorkspaceChange('admin');
                } else {
                  onWorkspaceChange('user');
                }
              }}
            >
              <SelectTrigger size="sm" aria-label="Workspace">
                <SelectValue />
              </SelectTrigger>
              <SelectContent tone="obsidian">
                {session.is_admin && <SelectItem value="admin">Admin</SelectItem>}
                <SelectItem value="user">User</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <span className="block px-1 text-[10px] font-semibold tracking-wider text-[#b3b3b3] uppercase">
              Language
            </span>
            <Select
              tone="obsidian"
              value={locale}
              onValueChange={(value) => onLocaleChange(value === 'ko' ? 'ko' : 'en')}
            >
              <SelectTrigger size="sm" aria-label="Language">
                <SelectValue />
              </SelectTrigger>
              <SelectContent tone="obsidian">
                <SelectItem value="en">English</SelectItem>
                <SelectItem value="ko">한국어</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 rounded-lg border border-[#2c2c2c] bg-[#222222] px-2.5 py-2">
          <button
            type="button"
            onClick={() => {
              if (workspace === 'admin') {
                onWorkspaceChange('user');
              }
              onNavigate('credentials');
            }}
            className="flex min-w-0 flex-1 items-center gap-2.5 text-left focus-visible:outline-[#f5f5f5]"
            aria-label={t('nav.credentials', undefined, locale)}
          >
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[#2c2c2c] text-xs font-semibold text-[#f5f5f5]">
              {avatarChar}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-xs font-medium text-[#f5f5f5]">
                {displayName}
              </span>
              <span className="block truncate text-[11px] text-[#b3b3b3]">{roleLabel}</span>
            </span>
          </button>

          <Button
            variant="rail"
            size="icon"
            className="h-7 w-7 shrink-0 border-transparent bg-transparent text-[#b3b3b3] hover:bg-[#2c2c2c] hover:text-[#f5f5f5]"
            onClick={onSignOut}
            aria-label={t('nav.sign_out', undefined, locale)}
            title={t('nav.sign_out', undefined, locale)}
          >
            <LogOut className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>
    </div>
  );
}
