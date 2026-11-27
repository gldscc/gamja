import * as React from 'react';
import {
  Activity,
  Database,
  Disc,
  FolderOpen,
  HardDrive,
  KeyRound,
  LayoutGrid,
  LogOut,
  Menu,
  Network,
  Package,
  Search,
  ShieldCheck,
  Stethoscope,
  Webhook,
  Workflow,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';
import { t } from '@/lib/i18n';
import type { Locale, Session } from '@/lib/types';
import { cn } from '@/lib/utils';

export type WorkspaceKind = 'admin' | 'user';
export type AdminPage = 'overview' | 'topology' | 'data' | 'automation' | 'security';
export type UserPage =
  | 'buckets'
  | 'tables'
  | 'files'
  | 'registry'
  | 'volumes'
  | 'webhooks'
  | 'credentials';
export type NavPage = AdminPage | UserPage;

interface NavItemDef {
  id: NavPage;
  labelKey?: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const ADMIN_NAV_ITEMS: readonly NavItemDef[] = [
  { id: 'overview', label: 'Overview', icon: LayoutGrid },
  { id: 'topology', label: 'Topology', icon: Network },
  { id: 'data', label: 'Data', icon: Database },
  { id: 'automation', label: 'Automation', icon: Workflow },
  { id: 'security', label: 'Security', icon: ShieldCheck },
];

const USER_NAV_ITEMS: readonly NavItemDef[] = [
  { id: 'buckets', labelKey: 'nav.buckets', label: 'Buckets', icon: HardDrive },
  { id: 'tables', labelKey: 'nav.tables', label: 'Tables & Vector', icon: Database },
  { id: 'files', labelKey: 'nav.files', label: 'File shares', icon: FolderOpen },
  { id: 'registry', labelKey: 'nav.registry', label: 'Registry', icon: Package },
  { id: 'volumes', labelKey: 'nav.block_volumes', label: 'Block volumes', icon: Disc },
  { id: 'webhooks', labelKey: 'nav.webhooks', label: 'Webhooks & CDC', icon: Webhook },
  { id: 'credentials', labelKey: 'nav.credentials', label: 'Credentials', icon: KeyRound },
];

export interface ConsoleShellProps {
  session: Session;
  workspace: WorkspaceKind;
  activePage: NavPage;
  pageTitle: string;
  locale: Locale;
  onNavigate: (page: NavPage) => void;
  onWorkspaceChange: (workspace: WorkspaceKind) => void;
  onLocaleChange: (locale: Locale) => void;
  onSignOut: () => void;
  onOpenQuickOpen: () => void;
  onOpenDoctor?: () => void;
  children: React.ReactNode;
}

interface SidebarBodyProps {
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

function SidebarBody({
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
}: SidebarBodyProps) {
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

export function ConsoleShell({
  session,
  workspace,
  activePage,
  pageTitle,
  locale,
  onNavigate,
  onWorkspaceChange,
  onLocaleChange,
  onSignOut,
  onOpenQuickOpen,
  onOpenDoctor,
  children,
}: ConsoleShellProps) {
  const [mobileOpen, setMobileOpen] = React.useState(false);
  const [brandSrc, setBrandSrc] = React.useState('/console/assets/brand/logo-inverse.svg');

  const handleBrandError = React.useCallback(() => {
    setBrandSrc((prev) =>
      prev !== '/console/assets/brand/mark-inverse.svg'
        ? '/console/assets/brand/mark-inverse.svg'
        : prev,
    );
  }, []);

  const handleMobileNavigate = React.useCallback(
    (page: NavPage) => {
      setMobileOpen(false);
      onNavigate(page);
    },
    [onNavigate],
  );

  const handleMobileWorkspaceChange = React.useCallback(
    (next: WorkspaceKind) => {
      setMobileOpen(false);
      onWorkspaceChange(next);
    },
    [onWorkspaceChange],
  );

  return (
    <div className="min-h-screen bg-[#fafafa] text-[#161616]">
      <aside
        aria-label="Sidebar navigation"
        className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:z-30 lg:flex lg:w-[248px] lg:flex-col lg:border-r lg:border-[#2c2c2c] lg:bg-[#151515]"
      >
        <SidebarBody
          session={session}
          workspace={workspace}
          activePage={activePage}
          locale={locale}
          brandSrc={brandSrc}
          onBrandError={handleBrandError}
          onNavigate={onNavigate}
          onWorkspaceChange={onWorkspaceChange}
          onLocaleChange={onLocaleChange}
          onSignOut={onSignOut}
        />
      </aside>

      <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent
          side="left"
          className="w-[248px] max-w-[248px] border-r border-[#2c2c2c] bg-[#151515] p-0 text-[#f5f5f5] [&>button]:top-3.5 [&>button]:right-3 [&>button]:text-[#b3b3b3] [&>button:hover]:bg-[#222222] [&>button:hover]:text-[#f5f5f5]"
        >
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          <SidebarBody
            session={session}
            workspace={workspace}
            activePage={activePage}
            locale={locale}
            brandSrc={brandSrc}
            onBrandError={handleBrandError}
            onNavigate={handleMobileNavigate}
            onWorkspaceChange={handleMobileWorkspaceChange}
            onLocaleChange={onLocaleChange}
            onSignOut={onSignOut}
          />
        </SheetContent>
      </Sheet>

      <div className="flex min-h-screen flex-col lg:pl-[248px]">
        <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-[#e7e7e7] bg-[#ffffff] px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <Button
              variant="secondary"
              size="icon"
              className="lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </Button>
            <h1 className="truncate text-base font-semibold tracking-tight text-[#161616]">
              {pageTitle}
            </h1>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={onOpenQuickOpen}
              aria-label="Quick Open"
              className="gap-2"
            >
              <Search className="h-3.5 w-3.5 text-[#595959]" />
              <span className="hidden sm:inline">Quick Open</span>
              <kbd className="rounded border border-[#e7e7e7] bg-[#fafafa] px-1.5 py-0.5 font-mono-gamja text-[10px] text-[#595959]">
                ⌘K
              </kbd>
            </Button>

            {workspace === 'admin' && session.is_admin && onOpenDoctor && (
              <Button
                variant="secondary"
                size="sm"
                onClick={onOpenDoctor}
                aria-label="Doctor diagnostics"
              >
                <Stethoscope className="h-3.5 w-3.5 text-[#595959]" />
                <span>Doctor</span>
              </Button>
            )}
          </div>
        </header>

        <main id="main-content" className="flex-1 p-4 lg:p-6">
          <div className="mx-auto w-full max-w-7xl">{children}</div>
        </main>
      </div>
    </div>
  );
}

export const SHELL_ICONS = { Activity };
