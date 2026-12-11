import { RefreshCw } from 'lucide-react';
import * as React from 'react';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { LoginView } from '@/components/auth/LoginView';
import { BootStatusCard } from '@/components/layout/BootStatusCard';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import {
  ADMIN_HOME_PAGE,
  ADMIN_PAGES,
  type AdminPage,
  findPage,
  type NavPage,
  pageLabel,
} from '@/components/layout/consoleNav';
import { lazyView, ViewErrorBoundary, ViewLoadingFallback } from '@/components/layout/ViewBoundary';
import { DiagnosticsModals, useAdminOverlays } from '@/components/modals/DiagnosticsModals';
import { NotificationProvider, useToast } from '@/components/shared/notifications';
import { ErrorState, SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { TooltipProvider } from '@/components/ui/tooltip';
import { useConsolePolling } from '@/hooks/useConsolePolling';
import { useConsoleSession } from '@/hooks/useConsoleSession';
import { useSyncNotifications } from '@/hooks/useSyncNotifications';
import { t } from '@/lib/i18n';
import { formatAdminHashRoute, parseAdminHashRoute } from '@/lib/adminRouting';

const OverviewView = lazyView(() =>
  import('@/views/admin/OverviewView').then((m) => ({ default: m.OverviewView })),
);
const TopologyView = lazyView(() =>
  import('@/views/admin/TopologyView').then((m) => ({ default: m.TopologyView })),
);
const DataView = lazyView(() =>
  import('@/views/admin/DataView').then((m) => ({ default: m.DataView })),
);
const AutomationView = lazyView(() =>
  import('@/views/admin/AutomationView').then((m) => ({ default: m.AutomationView })),
);
const SecurityView = lazyView(() =>
  import('@/views/admin/SecurityView').then((m) => ({ default: m.SecurityView })),
);

const ADMIN_VIEWS: Record<
  AdminPage,
  React.LazyExoticComponent<React.ComponentType<AdminViewsSharedProps>>
> = {
  overview: OverviewView,
  topology: TopologyView,
  data: DataView,
  automation: AutomationView,
  security: SecurityView,
};

export interface AdminAppProps {
  onPortalRedirect?: (url: string) => void;
}

function defaultPortalRedirect(url: string): void {
  window.location.assign(url);
}

function userPortalHref(preserveHash = true): string {
  const hash = preserveHash && typeof window !== 'undefined' ? window.location.hash : '';
  return `/console/user/${hash}`;
}

function AdminConsoleApp({ onPortalRedirect = defaultPortalRedirect }: AdminAppProps) {
  const { toast, notify } = useToast();
  const [activePage, setActivePage] = React.useState<AdminPage>(ADMIN_HOME_PAGE);

  const lifecycleRef = React.useRef<{ dispose: () => void; clear: () => void }>({
    dispose: () => {},
    clear: () => {},
  });

  const sessionState = useConsoleSession({
    onSessionReady: (readySession) => {
      if (!readySession.is_admin) {
        onPortalRedirect(userPortalHref(true));
        return;
      }
      const next = parseAdminHashRoute();
      if (next === null) {
        onPortalRedirect(userPortalHref(true));
        return;
      }
      setActivePage(next);
    },
    onBeforeSignOut: () => lifecycleRef.current.dispose(),
    onAfterSignOut: () => lifecycleRef.current.clear(),
  });

  const { phase, session } = sessionState;
  const polling = useConsolePolling({
    phase,
    session,
    workspace: 'admin',
    onSessionExpired: sessionState.handleSessionExpired,
  });
  useSyncNotifications(polling.adminSync, polling.refreshAdminState);
  const overlays = useAdminOverlays({
    session,
    enabled: phase === 'ready',
    onToast: toast,
  });
  lifecycleRef.current = {
    dispose: polling.disposeAdminPolling,
    clear: () => {
      polling.clearAdminData();
      overlays.resetPilotOverlays();
    },
  };

  React.useEffect(() => {
    if (phase !== 'ready' || !session?.is_admin) return;
    const onHashChange = () => {
      const next = parseAdminHashRoute();
      if (next === null) {
        onPortalRedirect(userPortalHref(true));
        return;
      }
      setActivePage(next);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [phase, session?.is_admin, onPortalRedirect]);

  const navigate = React.useCallback((nextPage: NavPage) => {
    const page = findPage(ADMIN_PAGES, nextPage)?.id ?? ADMIN_HOME_PAGE;
    setActivePage(page);
    window.location.hash = formatAdminHashRoute(page);
  }, []);

  if (phase === 'booting') return <BootStatusCard title="Connecting" />;
  if (phase === 'offline') {
    return (
      <BootStatusCard
        title="Connection unavailable"
        onRetry={() => void sessionState.boot()}
      />
    );
  }
  if (phase === 'login' || !session) {
    return (
      <LoginView
        authStatus={sessionState.authStatus}
        locale={sessionState.locale}
        onLocaleChange={sessionState.handleLocaleChange}
        onLoginSuccess={sessionState.enterSession}
        initialError={sessionState.loginError}
      />
    );
  }
  if (!session.is_admin) {
    return (
      <BootStatusCard
        title="Redirecting to User Portal"
        onRetry={() => onPortalRedirect(userPortalHref(true))}
      />
    );
  }

  const activePageDef = findPage(ADMIN_PAGES, activePage);
  const pageTitle = activePageDef ? pageLabel(activePageDef, sessionState.locale) : '';
  const ActiveAdminView = ADMIN_VIEWS[activePage];

  return (
    <>
      <ConsoleShell
        session={session}
        workspace="admin"
        navItems={ADMIN_PAGES}
        homePage={ADMIN_HOME_PAGE}
        activePage={activePage}
        locale={sessionState.locale}
        onNavigate={navigate}
        onWorkspaceChange={(next) => {
          if (next === 'user') onPortalRedirect(userPortalHref(false));
        }}
        onLocaleChange={sessionState.handleLocaleChange}
        onSignOut={() => void sessionState.handleSignOut()}
        onOpenQuickOpen={() => overlays.setQuickOpen(true)}
        onOpenDoctor={() => overlays.setDoctorOpen(true)}
        adminSync={polling.adminSync}
        onRetrySync={polling.refreshAdminState}
      >
        <ViewErrorBoundary
          key={`admin:${activePage}`}
          resetKey={`admin:${activePage}`}
          onReset={() => void polling.refreshAdminState()}
        >
          <React.Suspense fallback={<ViewLoadingFallback />}>
            {polling.clusterSnapshot && ActiveAdminView ? (
              <ActiveAdminView
                snapshot={polling.clusterSnapshot}
                telemetry={polling.telemetry}
                telemetrySync={polling.telemetrySync}
                csrfToken={session.csrf_token}
                onOpenDetail={overlays.openDetail}
                onTriggerAdminOp={(op) => void overlays.triggerAdminOp(op)}
                onRefresh={() => void polling.refreshAdminState()}
                onNavigate={navigate}
              />
            ) : polling.adminSync.status === 'error' && polling.adminSync.error ? (
              <ErrorState
                error={polling.adminSync.error}
                subject={t('state.subject.cluster_snapshot', undefined, sessionState.locale)}
                onRetry={() => void polling.refreshAdminState()}
              />
            ) : (
              <Card>
                <CardContent className="flex items-start gap-4 p-6">
                  <SkeletonLines lines={4} className="flex-1" />
                  {/* A first request can hang without failing; keep a manual refresh. */}
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void polling.refreshAdminState()}
                    icon={RefreshCw}
                  >
                    {t('nav.refresh', undefined, sessionState.locale)}
                  </Button>
                </CardContent>
              </Card>
            )}
          </React.Suspense>
        </ViewErrorBoundary>
      </ConsoleShell>

      <DiagnosticsModals
        session={session}
        pageTitle={pageTitle}
        locale={sessionState.locale}
        clusterSnapshot={polling.clusterSnapshot}
        autopilotStatus={polling.autopilotStatus}
        autopilotSync={polling.autopilotSync}
        overlays={overlays}
        onNavigate={navigate}
        onOpExecuted={(reply) => {
          notify({
            tone: reply.ok ? 'success' : 'error',
            title: `Audit #${reply.audit_seq}: ${reply.outcome ?? (reply.ok ? 'ok' : 'failed')}`,
            detail: reply.detail,
            persist: !reply.ok,
          });
          void polling.refreshAdminState();
        }}
        onOpOutcomeUncertain={() => {
          notify({
            tone: 'warning',
            title: t('op.timeout_notify_title', undefined, sessionState.locale),
            detail: t('op.err_timeout', undefined, sessionState.locale),
            persist: true,
          });
          void polling.refreshAdminState();
        }}
        onRefreshAdminState={() => void polling.refreshAdminState()}
      />
    </>
  );
}

export function AdminApp(props: AdminAppProps = {}) {
  return (
    <TooltipProvider delayDuration={250}>
      <NotificationProvider>
        <AdminConsoleApp {...props} />
      </NotificationProvider>
    </TooltipProvider>
  );
}
