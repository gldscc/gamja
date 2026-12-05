import * as React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import type { AdminPage, NavPage, WorkspaceKind } from '@/components/layout/ConsoleShell';
import type { UserSelectionState } from '@/components/modals/DiagnosticsModals';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { ErrorState, SkeletonLines } from '@/components/shared/state';
import type { SyncState } from '@/hooks/useConsolePolling';
import type {
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ConsoleAdminOp,
  Locale,
  Session,
  ShareInfo,
  TableOverviewView,
  UserVolume,
} from '@/lib/types';

const OverviewView = React.lazy(() =>
  import('@/views/admin/OverviewView').then((m) => ({ default: m.OverviewView })),
);
const TopologyView = React.lazy(() =>
  import('@/views/admin/TopologyView').then((m) => ({ default: m.TopologyView })),
);
const DataView = React.lazy(() =>
  import('@/views/admin/DataView').then((m) => ({ default: m.DataView })),
);
const AutomationView = React.lazy(() =>
  import('@/views/admin/AutomationView').then((m) => ({ default: m.AutomationView })),
);
const SecurityView = React.lazy(() =>
  import('@/views/admin/SecurityView').then((m) => ({ default: m.SecurityView })),
);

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

function ViewLoadingFallback() {
  return (
    <Card aria-busy="true">
      <CardContent className="flex items-center gap-2.5 p-6 text-xs text-muted">
        <RefreshCw className="h-3.5 w-3.5 animate-spin text-muted" />
        <span>Loading view...</span>
      </CardContent>
    </Card>
  );
}

interface ViewErrorBoundaryProps {
  resetKey: string;
  onReset?: () => void;
  children: React.ReactNode;
}

interface ViewErrorBoundaryState {
  error: Error | null;
}

export class ViewErrorBoundary extends React.Component<
  ViewErrorBoundaryProps,
  ViewErrorBoundaryState
> {
  state: ViewErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ViewErrorBoundaryState {
    return { error };
  }

  componentDidUpdate(prevProps: ViewErrorBoundaryProps) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error !== null) {
      this.setState({ error: null });
    }
  }

  private handleReset = () => {
    this.setState({ error: null });
    this.props.onReset?.();
  };

  render() {
    if (this.state.error) {
      return (
        <Card role="alert">
          <CardContent className="flex flex-col gap-3 p-6 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-danger" />
              <div className="space-y-1">
                <div className="text-sm font-semibold text-ink">View failed to render</div>
                <div className="font-mono-gamja text-xs text-muted">
                  {this.state.error.message || 'An unexpected error occurred while rendering this view.'}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button variant="secondary" size="sm" onClick={this.handleReset}>
                <RefreshCw className="h-3.5 w-3.5" />
                <span>Retry</span>
              </Button>
            </div>
          </CardContent>
        </Card>
      );
    }
    return this.props.children;
  }
}

export interface UserInventoryCallbacks {
  onBucketsLoaded: (buckets: string[]) => void;
  onTablesLoaded: (tables: TableOverviewView[]) => void;
  onSharesLoaded: (shares: ShareInfo[]) => void;
  onReposLoaded: (repos: string[]) => void;
  onVolumesLoaded: (volumes: UserVolume[]) => void;
}

export interface PageRouterProps {
  workspace: WorkspaceKind;
  activePage: NavPage;
  session: Session;
  locale: Locale;
  clusterSnapshot: ClusterSnapshot | null;
  telemetry: ClusterTelemetrySummary | null;
  adminSync: SyncState;
  telemetrySync: SyncState;
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
  onRefreshAdmin: () => void;
  onNavigateAdmin: (page: AdminPage) => void;
  selection: UserSelectionState;
  onUpdateSelection: (patch: Partial<UserSelectionState>) => void;
  inventorySetters: UserInventoryCallbacks;
}

export function PageRouter({
  workspace,
  activePage,
  session,
  locale,
  clusterSnapshot,
  telemetry,
  adminSync,
  telemetrySync,
  onOpenDetail,
  onTriggerAdminOp,
  onRefreshAdmin,
  onNavigateAdmin,
  selection,
  onUpdateSelection,
  inventorySetters,
}: PageRouterProps) {
  const ActiveAdminView = workspace === 'admin' ? ADMIN_VIEWS[activePage as AdminPage] : undefined;

  return (
    <ViewErrorBoundary
      key={`${workspace}:${activePage}`}
      resetKey={`${workspace}:${activePage}`}
      onReset={workspace === 'admin' ? onRefreshAdmin : undefined}
    >
      <React.Suspense fallback={<ViewLoadingFallback />}>
        {workspace === 'admin' ? (
          clusterSnapshot && ActiveAdminView ? (
            <ActiveAdminView
              snapshot={clusterSnapshot}
              telemetry={telemetry}
              telemetrySync={telemetrySync}
              csrfToken={session.csrf_token}
              onOpenDetail={onOpenDetail}
              onTriggerAdminOp={onTriggerAdminOp}
              onRefresh={onRefreshAdmin}
              onNavigate={onNavigateAdmin}
            />
          ) : adminSync.status === 'error' && adminSync.error ? (
            <ErrorState error={adminSync.error} subject="the cluster snapshot" onRetry={onRefreshAdmin} />
          ) : (
            <Card>
              <CardContent className="flex items-start gap-4 p-6">
                <SkeletonLines lines={4} className="flex-1" />
                {/* A first request can hang without failing; keep a manual refresh. */}
                <Button variant="secondary" size="sm" onClick={onRefreshAdmin}>
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>Refresh</span>
                </Button>
              </CardContent>
            </Card>
          )
        ) : (
          <>
            {activePage === 'buckets' && (
              <BucketsView
                csrfToken={session.csrf_token}
                locale={locale}
                selectedBucket={selection.bucket}
                onSelectBucket={(bucket) => onUpdateSelection({ bucket })}
                onBucketsLoaded={inventorySetters.onBucketsLoaded}
              />
            )}
            {activePage === 'tables' && (
              <UserTablesView
                csrfToken={session.csrf_token}
                locale={locale}
                selectedTableName={selection.tableName}
                onSelectTableName={(tableName) => onUpdateSelection({ tableName })}
                onTablesLoaded={inventorySetters.onTablesLoaded}
              />
            )}
            {activePage === 'files' && (
              <FilesView
                csrfToken={session.csrf_token}
                locale={locale}
                selectedShareId={selection.shareId}
                onSelectShareId={(shareId) => onUpdateSelection({ shareId })}
                onSharesLoaded={inventorySetters.onSharesLoaded}
              />
            )}
            {activePage === 'registry' && (
              <RegistryView
                csrfToken={session.csrf_token}
                locale={locale}
                selectedRepo={selection.repo}
                onSelectRepo={(repo) => onUpdateSelection({ repo })}
                onReposLoaded={inventorySetters.onReposLoaded}
              />
            )}
            {activePage === 'volumes' && (
              <UserVolumesView
                csrfToken={session.csrf_token}
                locale={locale}
                selectedVolumeId={selection.volumeId}
                onSelectVolumeId={(volumeId) => onUpdateSelection({ volumeId })}
                onVolumesLoaded={inventorySetters.onVolumesLoaded}
              />
            )}
            {activePage === 'webhooks' && (
              <UserWebhooksView csrfToken={session.csrf_token} locale={locale} />
            )}
            {activePage === 'credentials' && <CredentialsView session={session} locale={locale} />}
          </>
        )}
      </React.Suspense>
    </ViewErrorBoundary>
  );
}
