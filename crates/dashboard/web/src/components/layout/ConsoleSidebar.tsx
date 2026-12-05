import { ChevronsUpDown, KeyRound, Languages, LogOut } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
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

const LOCALES: Array<{ value: Locale; label: string }> = [
  { value: 'en', label: 'English' },
  { value: 'ko', label: '한국어' },
];

/** Two-option segmented switch with a sliding thumb. */
function WorkspaceSwitch({
  value,
  locale,
  onChange,
}: {
  value: WorkspaceKind;
  locale: Locale;
  onChange: (next: WorkspaceKind) => void;
}) {
  const options: Array<{ value: WorkspaceKind; label: string }> = [
    { value: 'admin', label: t('space.admin_short', undefined, locale) },
    { value: 'user', label: t('space.user_short', undefined, locale) },
  ];
  return (
    <div
      role="radiogroup"
      aria-label={t('space.workspace', undefined, locale)}
      className="relative grid grid-cols-2 rounded-lg bg-rail-surface p-0.5"
    >
      <span
        aria-hidden
        className={cn(
          'absolute inset-y-0.5 left-0.5 w-[calc(50%-0.125rem)] rounded-md bg-rail-hover shadow-sm transition-gamja-slow',
          value === 'user' && 'translate-x-full',
        )}
      />
      {options.map((option) => {
        const checked = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={checked}
            onClick={() => !checked && onChange(option.value)}
            className={cn(
              'relative z-10 h-7 rounded-md text-xs font-medium transition-gamja-fast focus-visible:outline-rail-ink',
              checked ? 'text-rail-ink' : 'text-rail-muted hover:text-rail-secondary',
            )}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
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
  const displayName = session.viewer_range?.display_name || session.principal || t('login.account', undefined, locale);
  const avatarChar = (displayName.trim()[0] || 'A').toUpperCase();
  const roleLabel = session.role || (session.is_admin ? t('space.admin_short', undefined, locale) : t('space.user_short', undefined, locale));

  const isAdminWorkspace = workspace === 'admin' && session.is_admin;
  return (
    <div className="flex h-full flex-col bg-rail text-rail-ink">
      <div className="flex h-14 shrink-0 items-center px-4">
        <button
          type="button"
          onClick={() => onNavigate(isAdminWorkspace ? 'overview' : 'buckets')}
          aria-label={t('nav.home', undefined, locale)}
          className="inline-flex items-center rounded-md focus-visible:outline-rail-ink"
        >
          <img src={brandSrc} alt="Gamja" className="h-6 w-auto" onError={onBrandError} />
        </button>
      </div>

      {session.is_admin && (
        <div className="shrink-0 px-3 pb-2">
          <WorkspaceSwitch value={isAdminWorkspace ? 'admin' : 'user'} locale={locale} onChange={onWorkspaceChange} />
        </div>
      )}

      <nav aria-label={t('nav.primary', undefined, locale)} className="flex-1 overflow-y-auto px-3 py-2">
        <ul className="space-y-0.5">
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
                    'flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-sm font-medium transition-gamja-fast focus-visible:outline-rail-ink active:scale-[0.98]',
                    active
                      ? 'bg-rail-hover text-rail-ink'
                      : 'text-rail-secondary hover:bg-rail-surface hover:text-rail-ink',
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

      <div className="shrink-0 border-t border-rail-surface p-2">
        <DropdownMenu>
          <DropdownMenuTrigger
            aria-label={t('nav.account_menu', undefined, locale)}
            className="flex w-full items-center gap-2.5 rounded-lg px-2 py-2 text-left transition-gamja-fast hover:bg-rail-surface focus-visible:outline-rail-ink data-[state=open]:bg-rail-surface"
          >
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-rail-hover text-xs font-semibold text-rail-ink">
              {avatarChar}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-xs font-medium text-rail-ink">{displayName}</span>
              <span className="block truncate text-2xs text-rail-muted">{roleLabel}</span>
            </span>
            <ChevronsUpDown className="h-3.5 w-3.5 shrink-0 text-rail-muted" />
          </DropdownMenuTrigger>
          <DropdownMenuContent
            tone="obsidian"
            side="top"
            align="start"
            className="w-[var(--radix-dropdown-menu-trigger-width)]"
          >
            <DropdownMenuItem
              onSelect={() => {
                if (workspace === 'admin') onWorkspaceChange('user');
                onNavigate('credentials');
              }}
            >
              <KeyRound className="h-3.5 w-3.5 opacity-70" />
              {t('nav.credentials', undefined, locale)}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuLabel className="flex items-center gap-1.5">
              <Languages className="h-3 w-3" />
              {t('nav.language', undefined, locale)}
            </DropdownMenuLabel>
            <DropdownMenuRadioGroup
              value={locale}
              onValueChange={(value) => onLocaleChange(value === 'ko' ? 'ko' : 'en')}
            >
              {LOCALES.map((option) => (
                <DropdownMenuRadioItem key={option.value} value={option.value}>
                  {option.label}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={onSignOut}>
              <LogOut className="h-3.5 w-3.5 opacity-70" />
              {t('nav.sign_out', undefined, locale)}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </div>
  );
}
