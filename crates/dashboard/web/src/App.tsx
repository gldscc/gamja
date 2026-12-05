import { RefreshCw } from 'lucide-react';
import * as React from 'react';
import { LoginView } from '@/components/auth/LoginView';
import { ConsoleShell, type NavPage, type WorkspaceKind } from '@/components/layout/ConsoleShell';
import { PageRouter } from '@/components/layout/PageRouter';
import {
  DiagnosticsModals,
  useAdminOverlays,
  type UserSelectionState,
} from '@/components/modals/DiagnosticsModals';
import { NotificationProvider, useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { TooltipProvider } from '@/components/ui/tooltip';
import { useConsolePolling } from '@/hooks/useConsolePolling';
import { useConsoleSession } from '@/hooks/useConsoleSession';
import { useSyncNotifications } from '@/hooks/useSyncNotifications';
import { formatHashRoute, getPageTitle, parseHashRoute, resolveWorkspace } from '@/lib/routing';

export { ViewErrorBoundary } from '@/components/layout/PageRouter';
export { createPollingController } from '@/lib/polling';
export { parseHashRoute } from '@/lib/routing';

function BootStatusCard({ title, onRetry }: { title: string; onRetry?: () => void }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas p-6 text-ink">
      <Card className="w-full max-w-sm">
        <CardContent className="flex flex-col items-center gap-4 p-8 text-center">
          <img src="/console/assets/brand/mark.svg" alt="Gamja" className="h-8 w-8" />
          <div className="text-sm font-semibold">{title}</div>
          {onRetry && (
            <Button variant="primary" size="md" onClick={onRetry} icon={RefreshCw}>
              Try again
            </Button>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function ConsoleApp() {
  const { toast } = useToast();
  const [workspace, setWorkspace] = React.useState<WorkspaceKind>('admin');
  const [activePage, setActivePage] = React.useState<NavPage>('overview');
  const [selection, setSelection] = React.useState<UserSelectionState>({
    bucket: null,
    tableName: null,
    shareId: null,
    repo: null,
    volumeId: null,
  });
  const updateSelection = React.useCallback(
    (patch: Partial<UserSelectionState>) => setSelection((prev) => ({ ...prev, ...patch })),
    [],
  );

  const lifecycleRef = React.useRef<{ dispose: () => void; clear: () => void }>({
    dispose: () => {},
    clear: () => {},
  });

  const sessionState = useConsoleSession({
    onSessionReady: (nextSession) => {
      const route = parseHashRoute(nextSession.is_admin);
      setWorkspace(route.workspace);
      setActivePage(route.page);
    },
    onBeforeSignOut: () => lifecycleRef.current.dispose(),
    onAfterSignOut: () => lifecycleRef.current.clear(),
  });

  const { phase, session } = sessionState;
  const polling = useConsolePolling({
    phase,
    session,
    workspace,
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
    if (phase !== 'ready' || !session) return;
    const onHashChange = () => {
      const route = parseHashRoute(session.is_admin);
      setWorkspace(route.workspace);
      setActivePage(route.page);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [phase, session]);

  const navigate = React.useCallback(
    (nextWorkspace: WorkspaceKind, nextPage: NavPage) => {
      const resolved = resolveWorkspace(nextWorkspace, Boolean(session?.is_admin));
      setWorkspace(resolved);
      setActivePage(nextPage);
      window.location.hash = formatHashRoute(resolved, nextPage);
    },
    [session?.is_admin],
  );

  const handleWorkspaceChange = React.useCallback(
    (next: WorkspaceKind) => {
      const targetAdmin = next === 'admin' && Boolean(session?.is_admin);
      navigate(targetAdmin ? 'admin' : 'user', targetAdmin ? 'overview' : 'buckets');
    },
    [navigate, session?.is_admin],
  );

  if (phase === 'booting') return <BootStatusCard title="Connecting" />;
  if (phase === 'offline') {
    return <BootStatusCard title="Connection unavailable" onRetry={() => void sessionState.boot()} />;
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

  const resolvedWorkspace = resolveWorkspace(workspace, session.is_admin);
  const pageTitle = getPageTitle(activePage);

  return (
    <>
      <ConsoleShell
        session={session}
        workspace={resolvedWorkspace}
        activePage={activePage}
        pageTitle={pageTitle}
        locale={sessionState.locale}
        onNavigate={(page) => navigate(resolvedWorkspace, page)}
        onWorkspaceChange={handleWorkspaceChange}
        onLocaleChange={sessionState.handleLocaleChange}
        onSignOut={() => void sessionState.handleSignOut()}
        onOpenQuickOpen={() => overlays.setQuickOpen(true)}
        onOpenDoctor={resolvedWorkspace === 'admin' ? () => overlays.setDoctorOpen(true) : undefined}
        adminSync={polling.adminSync}
        onRetrySync={polling.refreshAdminState}
      >
        <PageRouter
          workspace={resolvedWorkspace}
          activePage={activePage}
          session={session}
          locale={sessionState.locale}
          clusterSnapshot={polling.clusterSnapshot}
          telemetry={polling.telemetry}
          adminSync={polling.adminSync}
          telemetrySync={polling.telemetrySync}
          onOpenDetail={overlays.openDetail}
          onTriggerAdminOp={(op) => void overlays.triggerAdminOp(op)}
          onRefreshAdmin={() => void polling.refreshAdminState()}
          onNavigateAdmin={(page) => navigate('admin', page)}
          selection={selection}
          onUpdateSelection={updateSelection}
          inventorySetters={polling.inventorySetters}
        />
      </ConsoleShell>

      <DiagnosticsModals
        session={session}
        resolvedWorkspace={resolvedWorkspace}
        pageTitle={pageTitle}
        locale={sessionState.locale}
        clusterSnapshot={polling.clusterSnapshot}
        autopilotStatus={polling.autopilotStatus}
        inventory={polling.inventory}
        overlays={overlays}
        onNavigate={navigate}
        onUpdateSelection={updateSelection}
        onOpExecuted={(auditSeq, detail) => {
          toast(`Audit #${auditSeq}: ${detail}`, 'success');
          void polling.refreshAdminState();
        }}
        onRefreshAdminState={() => void polling.refreshAdminState()}
      />
    </>
  );
}

export function App() {
  return (
    <TooltipProvider delayDuration={250}>
      <NotificationProvider>
        <ConsoleApp />
      </NotificationProvider>
    </TooltipProvider>
  );
}
