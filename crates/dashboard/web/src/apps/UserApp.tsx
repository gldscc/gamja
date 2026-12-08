import * as React from 'react';
import { LoginView } from '@/components/auth/LoginView';
import { UserQuickOpenDialog } from '@/components/command/UserQuickOpenDialog';
import { BootStatusCard } from '@/components/layout/BootStatusCard';
import { ConsoleShell, type NavPage, type UserPage } from '@/components/layout/ConsoleShell';
import { USER_NAV_ITEMS } from '@/components/layout/userNav';
import { ViewErrorBoundary, ViewLoadingFallback } from '@/components/layout/ViewBoundary';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { useConsoleSession } from '@/hooks/useConsoleSession';
import { type UserSelectionState, useUserInventory } from '@/hooks/useUserInventory';
import { formatUserHashRoute, getUserPageTitle, parseUserHashRoute } from '@/lib/userRouting';

const BucketsView = React.lazy(() =>
  import('@/views/user/BucketsView').then((m) => ({ default: m.BucketsView })),
);
const UserTablesView = React.lazy(() =>
  import('@/views/user/UserTablesView').then((m) => ({ default: m.UserTablesView })),
);
const FilesView = React.lazy(() =>
  import('@/views/user/FilesView').then((m) => ({ default: m.FilesView })),
);
const RegistryView = React.lazy(() =>
  import('@/views/user/RegistryView').then((m) => ({ default: m.RegistryView })),
);
const UserVolumesView = React.lazy(() =>
  import('@/views/user/UserVolumesView').then((m) => ({ default: m.UserVolumesView })),
);
const UserWebhooksView = React.lazy(() =>
  import('@/views/user/UserWebhooksView').then((m) => ({ default: m.UserWebhooksView })),
);
const CredentialsView = React.lazy(() =>
  import('@/views/user/CredentialsView').then((m) => ({ default: m.CredentialsView })),
);

function UserConsoleApp() {
  const [activePage, setActivePage] = React.useState<UserPage>('buckets');
  const [quickOpen, setQuickOpen] = React.useState(false);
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

  const sessionState = useConsoleSession({
    onSessionReady: () => {
      setActivePage(parseUserHashRoute());
    },
    onAfterSignOut: () => {
      setQuickOpen(false);
    },
  });

  const { phase, session } = sessionState;
  const { inventory, inventorySetters } = useUserInventory({ phase, session });

  React.useEffect(() => {
    if (phase !== 'ready' || !session) return;
    const onHashChange = () => setActivePage(parseUserHashRoute());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [phase, session]);

  React.useEffect(() => {
    if (phase !== 'ready') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setQuickOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [phase]);

  const navigate = React.useCallback((nextPage: NavPage) => {
    const page = nextPage as UserPage;
    setActivePage(page);
    window.location.hash = formatUserHashRoute(page);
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

  const pageTitle = getUserPageTitle(activePage);

  return (
    <>
      <ConsoleShell
        session={session}
        workspace="user"
        navItems={USER_NAV_ITEMS}
        homePage="buckets"
        activePage={activePage}
        pageTitle={pageTitle}
        locale={sessionState.locale}
        onNavigate={navigate}
        onOpenCredentials={() => navigate('credentials')}
        onWorkspaceChange={
          session.is_admin
            ? (next) => {
                if (next === 'admin') window.location.assign('/console/');
              }
            : undefined
        }
        onLocaleChange={sessionState.handleLocaleChange}
        onSignOut={() => void sessionState.handleSignOut()}
        onOpenQuickOpen={() => setQuickOpen(true)}
      >
        <ViewErrorBoundary key={`user:${activePage}`} resetKey={`user:${activePage}`}>
          <React.Suspense fallback={<ViewLoadingFallback />}>
            {activePage === 'buckets' && (
              <BucketsView
                csrfToken={session.csrf_token}
                locale={sessionState.locale}
                selectedBucket={selection.bucket}
                onSelectBucket={(bucket) => updateSelection({ bucket })}
                onBucketsLoaded={inventorySetters.onBucketsLoaded}
              />
            )}
            {activePage === 'tables' && (
              <UserTablesView
                csrfToken={session.csrf_token}
                locale={sessionState.locale}
                selectedTableName={selection.tableName}
                onSelectTableName={(tableName) => updateSelection({ tableName })}
                onTablesLoaded={inventorySetters.onTablesLoaded}
              />
            )}
            {activePage === 'files' && (
              <FilesView
                csrfToken={session.csrf_token}
                locale={sessionState.locale}
                selectedShareId={selection.shareId}
                onSelectShareId={(shareId) => updateSelection({ shareId })}
                onSharesLoaded={inventorySetters.onSharesLoaded}
              />
            )}
            {activePage === 'registry' && (
              <RegistryView
                csrfToken={session.csrf_token}
                locale={sessionState.locale}
                selectedRepo={selection.repo}
                onSelectRepo={(repo) => updateSelection({ repo })}
                onReposLoaded={inventorySetters.onReposLoaded}
              />
            )}
            {activePage === 'volumes' && (
              <UserVolumesView
                csrfToken={session.csrf_token}
                locale={sessionState.locale}
                selectedVolumeId={selection.volumeId}
                onSelectVolumeId={(volumeId) => updateSelection({ volumeId })}
                onVolumesLoaded={inventorySetters.onVolumesLoaded}
              />
            )}
            {activePage === 'webhooks' && (
              <UserWebhooksView csrfToken={session.csrf_token} locale={sessionState.locale} />
            )}
            {activePage === 'credentials' && (
              <CredentialsView session={session} locale={sessionState.locale} />
            )}
          </React.Suspense>
        </ViewErrorBoundary>
      </ConsoleShell>

      <UserQuickOpenDialog
        open={quickOpen}
        onOpenChange={setQuickOpen}
        userTables={inventory.tables}
        buckets={inventory.buckets}
        shares={inventory.shares}
        repos={inventory.repos}
        volumes={inventory.volumes}
        onSelectNav={(pg) => {
          if (pg === 'buckets') updateSelection({ bucket: null });
          if (pg === 'tables') updateSelection({ tableName: null });
          if (pg === 'files') updateSelection({ shareId: null });
          if (pg === 'registry') updateSelection({ repo: null });
          if (pg === 'volumes') updateSelection({ volumeId: null });
          navigate(pg);
        }}
        onSelectUserTable={(tableName) => {
          updateSelection({ tableName });
          navigate('tables');
        }}
        onSelectBucket={(bucket) => {
          updateSelection({ bucket });
          navigate('buckets');
        }}
        onSelectShare={(shareId) => {
          updateSelection({ shareId });
          navigate('files');
        }}
        onSelectRepo={(repo) => {
          updateSelection({ repo });
          navigate('registry');
        }}
        onSelectVolume={(volumeId) => {
          updateSelection({ volumeId });
          navigate('volumes');
        }}
      />
    </>
  );
}

export function UserApp() {
  return (
    <TooltipProvider delayDuration={250}>
      <NotificationProvider>
        <UserConsoleApp />
      </NotificationProvider>
    </TooltipProvider>
  );
}
