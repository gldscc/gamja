import * as React from 'react';
import { Menu, Search, Stethoscope } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';
import type { Locale, Session } from '@/lib/types';
import type { AdminPage, NavPage, UserPage, WorkspaceKind } from './consoleNav';
import { ConsoleSidebar } from './ConsoleSidebar';

export type { AdminPage, NavPage, UserPage, WorkspaceKind };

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
        <ConsoleSidebar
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
          <ConsoleSidebar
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
