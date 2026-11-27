import * as React from 'react';
import { AlertCircle, CheckCircle2, RefreshCw, ShieldAlert, Stethoscope } from 'lucide-react';
import { LoginView } from '@/components/auth/LoginView';
import { QuickOpenDialog } from '@/components/command/QuickOpenDialog';
import {
  ConsoleShell,
  type AdminPage,
  type NavPage,
  type UserPage,
  type WorkspaceKind,
} from '@/components/layout/ConsoleShell';
import { isAutopilotActive, PilotWidget } from '@/components/pilot/PilotWidget';
import { DetailSheet, type DetailNodeAction, type DetailTarget } from '@/components/shared/DetailSheet';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { ToastProvider, useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { TooltipProvider } from '@/components/ui/tooltip';
import {
  ApiError,
  getAuthStatus,
  getAutopilotStatus,
  getCatalog,
  getClusterSnapshot,
  getOpsDoctor,
  getOpsPreflight,
  getOpsTelemetry,
  getRegistry,
  getSession,
  getShares,
  getUserTables,
  getUserVolumes,
  logout,
  previewAdminOp,
} from '@/lib/api';
import { getLocale, setLocale as persistLocale } from '@/lib/i18n';
import type {
  AdminOpPreviewReply,
  AuthStatus,
  AutopilotContext,
  AutopilotStatus,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ConsoleAdminOp,
  DoctorCheckItem,
  DoctorReport,
  Locale,
  PreflightReport,
  Session,
  ShareInfo,
  TableOverviewView,
  UserVolume,
} from '@/lib/types';
import {
  AutomationView,
  DataView,
  OverviewView,
  SecurityView,
  TopologyView,
} from '@/views/admin';
import {
  BucketsView,
  CredentialsView,
  FilesView,
  RegistryView,
  UserTablesView,
  UserVolumesView,
  UserWebhooksView,
} from '@/views/user';

const ADMIN_PAGES: readonly AdminPage[] = [
  'overview',
  'topology',
  'data',
  'automation',
  'security',
];

const USER_PAGES: readonly UserPage[] = [
  'buckets',
  'tables',
  'files',
  'registry',
  'volumes',
  'webhooks',
  'credentials',
];

const PAGE_TITLES: Record<NavPage, string> = {
  overview: 'Overview',
  topology: 'Topology',
  data: 'Data',
  automation: 'Automation',
  security: 'Security',
  buckets: 'Buckets',
  tables: 'Tables & Vector',
  files: 'File shares',
  registry: 'Registry',
  volumes: 'Block volumes',
  webhooks: 'Webhooks & CDC',
  credentials: 'Credentials',
};

export function parseHashRoute(isAdmin: boolean): { workspace: WorkspaceKind; page: NavPage } {
  const raw = (typeof window !== 'undefined' ? window.location.hash : '')
    .replace(/^#\/?/, '')
    .split('?')[0]
    .replace(/\/+$/, '')
    .toLowerCase();

  if (raw.startsWith('admin/')) {
    const sub = raw.slice(6) as AdminPage;
    if (isAdmin && ADMIN_PAGES.includes(sub)) {
      return { workspace: 'admin', page: sub };
    }
  }
  if (isAdmin && ADMIN_PAGES.includes(raw as AdminPage)) {
    return { workspace: 'admin', page: raw as AdminPage };
  }
  if (raw.startsWith('user/')) {
    const sub = raw.slice(5);
    if (sub === 'account') {
      return { workspace: 'user', page: 'credentials' };
    }
    if (USER_PAGES.includes(sub as UserPage)) {
      return { workspace: 'user', page: sub as UserPage };
    }
  }
  if (raw === 'user') {
    return { workspace: 'user', page: 'buckets' };
  }
  if (raw === 'account') {
    return { workspace: 'user', page: 'credentials' };
  }
  if (USER_PAGES.includes(raw as UserPage)) {
    return { workspace: 'user', page: raw as UserPage };
  }
  return isAdmin
    ? { workspace: 'admin', page: 'overview' }
    : { workspace: 'user', page: 'buckets' };
}

function buildAdminOpFromDetail(action: DetailNodeAction, targetId: string): ConsoleAdminOp {
  switch (action) {
    case 'node_drain':
      return { action: 'node_drain', target_node_id: targetId, reason: 'operator action' };
    case 'node_cordon':
      return { action: 'node_cordon', target_node_id: targetId, reason: 'operator action' };
    case 'node_uncordon':
      return { action: 'node_uncordon', target_node_id: targetId, reason: 'operator action' };
    case 'gc_trigger':
      return { action: 'gc_trigger', target_node_id: targetId, mark_timeout_ms: 5000, dry_run: false };
    case 'scrub':
      return { action: 'repl_reconcile', target_node_id: targetId };
  }
}

function DoctorDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [doctor, setDoctor] = React.useState<DoctorReport | null>(null);
  const [preflight, setPreflight] = React.useState<PreflightReport | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState('');

  const runDiagnostics = React.useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [docRes, preRes] = await Promise.all([
        getOpsDoctor(),
        getOpsPreflight().catch(() => null),
      ]);
      setDoctor(docRes);
      setPreflight(preRes);
    } catch {
      setError('Diagnostics unavailable.');
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (open) void runDiagnostics();
  }, [open, runDiagnostics]);

  const checks: DoctorCheckItem[] = doctor?.checks ?? preflight?.checks ?? [];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Stethoscope className="h-4 w-4 text-[#595959]" />
            <span>Cluster Doctor & Preflight</span>
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-3">
          {doctor && (
            <div className="grid grid-cols-4 gap-2 text-center text-xs">
              <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-2.5">
                <div className="text-[#595959]">Overall</div>
                <div className="mt-0.5 font-mono-gamja font-semibold uppercase text-[#161616]">
                  {doctor.overall}
                </div>
              </div>
              <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-2.5">
                <div className="text-[#595959]">Pass</div>
                <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-[#161616]">
                  {doctor.passed}
                </div>
              </div>
              <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-2.5">
                <div className="text-[#595959]">Warn</div>
                <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-[#92400e]">
                  {doctor.warned}
                </div>
              </div>
              <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-2.5">
                <div className="text-[#595959]">Fail</div>
                <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-[#991b1b]">
                  {doctor.failed}
                </div>
              </div>
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
              {error}
            </div>
          )}

          <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
            {loading && checks.length === 0 ? (
              <div className="py-6 text-center text-xs text-[#595959]">Running diagnostics...</div>
            ) : checks.length === 0 ? (
              <div className="py-6 text-center text-xs text-[#595959]">No checks returned.</div>
            ) : (
              checks.map((item) => (
                <div
                  key={item.id}
                  className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {item.status === 'pass' ? (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#15803d]" />
                      ) : item.status === 'warn' ? (
                        <AlertCircle className="h-3.5 w-3.5 shrink-0 text-[#b45309]" />
                      ) : (
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#b91c1c]" />
                      )}
                      <span className="font-mono-gamja font-semibold text-[#161616]">
                        {item.id}
                      </span>
                    </div>
                    <span className="font-mono-gamja text-[11px] uppercase text-[#595959]">
                      {item.category}
                    </span>
                  </div>
                  <div className="mt-1 text-[#161616]">{item.summary}</div>
                  {item.remediation && (
                    <div className="mt-1 font-mono-gamja text-[11px] text-[#595959]">
                      {item.remediation}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        <DialogFooter>
          <Button variant="secondary" size="sm" onClick={() => void runDiagnostics()} disabled={loading}>
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Re-run</span>
          </Button>
          <Button variant="primary" size="sm" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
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
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#b91c1c]" />
              <div className="space-y-1">
                <div className="text-sm font-semibold text-[#161616]">View failed to render</div>
                <div className="font-mono-gamja text-xs text-[#595959]">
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

function ConsoleApp() {
  const { toast } = useToast();

  // Boot & auth state
  const [phase, setPhase] = React.useState<'booting' | 'login' | 'ready' | 'offline'>('booting');
  const [session, setSession] = React.useState<Session | null>(null);
  const [authStatus, setAuthStatus] = React.useState<AuthStatus | null>(null);
  const [locale, setLocaleState] = React.useState<Locale>(() => getLocale());
  const [loginError, setLoginError] = React.useState('');

  // Navigation state
  const [workspace, setWorkspace] = React.useState<WorkspaceKind>('admin');
  const [activePage, setActivePage] = React.useState<NavPage>('overview');
  const [selectedBucket, setSelectedBucket] = React.useState<string | null>(null);
  const [selectedUserTable, setSelectedUserTable] = React.useState<string | null>(null);
  const [selectedShareId, setSelectedShareId] = React.useState<string | null>(null);
  const [selectedRepo, setSelectedRepo] = React.useState<string | null>(null);
  const [selectedVolumeId, setSelectedVolumeId] = React.useState<string | null>(null);

  // Admin cluster state
  const [clusterSnapshot, setClusterSnapshot] = React.useState<ClusterSnapshot | null>(null);
  const [telemetry, setTelemetry] = React.useState<ClusterTelemetrySummary | null>(null);
  const [autopilotStatus, setAutopilotStatus] = React.useState<AutopilotStatus | null>(null);

  // Quick Open inventory for user resources
  const [userBuckets, setUserBuckets] = React.useState<string[]>([]);
  const [userTables, setUserTables] = React.useState<TableOverviewView[]>([]);
  const [userShares, setUserShares] = React.useState<ShareInfo[]>([]);
  const [userRepos, setUserRepos] = React.useState<string[]>([]);
  const [userVolumes, setUserVolumes] = React.useState<UserVolume[]>([]);

  // Global overlays
  const [quickOpen, setQuickOpen] = React.useState(false);
  const [doctorOpen, setDoctorOpen] = React.useState(false);
  const [detailTarget, setDetailTarget] = React.useState<DetailTarget | null>(null);
  const [detailOpen, setDetailOpen] = React.useState(false);
  const [pendingOp, setPendingOp] = React.useState<ConsoleAdminOp | null>(null);
  const [pendingPreview, setPendingPreview] = React.useState<AdminOpPreviewReply | null>(null);
  const [guardedOpen, setGuardedOpen] = React.useState(false);

  // Pilot widget state
  const [pilotOpen, setPilotOpen] = React.useState(false);
  const [attachedPilotTarget, setAttachedPilotTarget] = React.useState<AutopilotContext | null>(null);

  const handleLocaleChange = React.useCallback((next: Locale) => {
    const resolved = persistLocale(next);
    setLocaleState(resolved);
  }, []);

  const enterSession = React.useCallback((nextSession: Session) => {
    setSession(nextSession);
    const route = parseHashRoute(nextSession.is_admin);
    setWorkspace(route.workspace);
    setActivePage(route.page);
    setPhase('ready');
    getAuthStatus()
      .then(setAuthStatus)
      .catch(() => setAuthStatus(null));
  }, []);

  const boot = React.useCallback(async () => {
    setPhase('booting');
    setLoginError('');
    try {
      const sess = await getSession();
      enterSession(sess);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        try {
          const status = await getAuthStatus();
          setAuthStatus(status);
          setPhase('login');
        } catch {
          setPhase('offline');
        }
      } else {
        setPhase('offline');
      }
    }
  }, [enterSession]);

  React.useEffect(() => {
    void boot();
  }, [boot]);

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

  const refreshAdminState = React.useCallback(async () => {
    if (!session?.is_admin) return;
    try {
      const [snap, tel, ap] = await Promise.all([
        getClusterSnapshot(),
        getOpsTelemetry('1m').catch(() => null),
        getAutopilotStatus().catch(() => null),
      ]);
      setClusterSnapshot(snap);
      setTelemetry(tel);
      setAutopilotStatus(ap);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        setSession(null);
        setLoginError('Session expired or access denied.');
        setPhase('login');
      }
    }
  }, [session?.is_admin]);

  React.useEffect(() => {
    if (phase !== 'ready' || !session?.is_admin || workspace !== 'admin') return;
    void refreshAdminState();
    const timer = setInterval(() => {
      if (!document.hidden) void refreshAdminState();
    }, 5000);
    return () => clearInterval(timer);
  }, [phase, session?.is_admin, workspace, refreshAdminState]);

  // Preload lightweight user resource lists for Quick Open
  React.useEffect(() => {
    if (phase !== 'ready' || !session) return;
    void Promise.all([
      getCatalog()
        .then((r) => setUserBuckets(r.buckets ?? []))
        .catch(() => {}),
      getUserTables()
        .then((r) => setUserTables(r.tables ?? []))
        .catch(() => {}),
      getShares()
        .then((r) => setUserShares(r.shares ?? []))
        .catch(() => {}),
      getRegistry({}, { csrf: session.csrf_token })
        .then((r) =>
          setUserRepos((r.items ?? []).filter((x): x is string => typeof x === 'string')),
        )
        .catch(() => {}),
      getUserVolumes()
        .then((r) => setUserVolumes(r.volumes ?? []))
        .catch(() => {}),
    ]);
  }, [phase, session]);

  // Global Cmd+K / Ctrl+K shortcut
  React.useEffect(() => {
    if (phase !== 'ready') return;
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && (event.key ?? '').toLowerCase() === 'k') {
        event.preventDefault();
        setQuickOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [phase]);

  const navigate = React.useCallback(
    (nextWorkspace: WorkspaceKind, nextPage: NavPage) => {
      const resolvedWorkspace: WorkspaceKind =
        nextWorkspace === 'admin' && session?.is_admin ? 'admin' : 'user';
      setWorkspace(resolvedWorkspace);
      setActivePage(nextPage);
      if (resolvedWorkspace === 'admin') {
        window.location.hash = `#/admin/${nextPage}`;
      } else {
        window.location.hash = `#/${nextPage}`;
      }
    },
    [session?.is_admin],
  );

  const handleWorkspaceChange = React.useCallback(
    (next: WorkspaceKind) => {
      if (next === 'admin' && session?.is_admin) {
        navigate('admin', 'overview');
      } else {
        navigate('user', 'buckets');
      }
    },
    [navigate, session?.is_admin],
  );

  const handleSignOut = React.useCallback(async () => {
    if (!session) return;
    try {
      await logout(session.csrf_token);
    } catch {
      // Proceed to login view even if session already expired.
    }
    setSession(null);
    setClusterSnapshot(null);
    setTelemetry(null);
    setAutopilotStatus(null);
    setPilotOpen(false);
    setAttachedPilotTarget(null);
    setPhase('login');
    getAuthStatus()
      .then(setAuthStatus)
      .catch(() => setAuthStatus(null));
  }, [session]);

  const handleTriggerAdminOp = React.useCallback(
    async (op: ConsoleAdminOp) => {
      if (!session) return;
      try {
        const preview = await previewAdminOp(op, session.csrf_token);
        setPendingOp(op);
        setPendingPreview(preview);
        setGuardedOpen(true);
      } catch (err) {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          toast('Administrator authorization required.', 'error');
        } else {
          toast('Failed to prepare operation preview.', 'error');
        }
      }
    },
    [session, toast],
  );

  const handleOpenDetail = React.useCallback((target: DetailTarget) => {
    setDetailTarget(target);
    setDetailOpen(true);
  }, []);

  const handleDetailNodeAction = React.useCallback(
    (action: DetailNodeAction, targetId: string) => {
      setDetailOpen(false);
      void handleTriggerAdminOp(buildAdminOpFromDetail(action, targetId));
    },
    [handleTriggerAdminOp],
  );

  const handleDetailTableAction = React.useCallback(
    (action: 'table_split_partition' | 'table_compact_vectors', table: TableOverviewView) => {
      setDetailOpen(false);
      if (action === 'table_split_partition') {
        void handleTriggerAdminOp({
          action: 'table_split_partition',
          table: table.name,
          partition_id: table.partitions[0]?.partition_id ?? 0,
          expected_epoch: table.directory_epoch,
        });
      } else {
        void handleTriggerAdminOp({
          action: 'table_compact_vectors',
          table: table.name,
          index_name: table.vector_indexes[0]?.name ?? '',
        });
      }
    },
    [handleTriggerAdminOp],
  );

  const handleAskPilotFromDetail = React.useCallback((context: AutopilotContext) => {
    setDetailOpen(false);
    setAttachedPilotTarget(context);
    setPilotOpen(true);
  }, []);

  if (phase === 'booting') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#fafafa] p-6 text-[#161616]">
        <Card className="w-full max-w-sm">
          <CardContent className="flex flex-col items-center gap-3 p-8 text-center">
            <img src="/console/assets/brand/mark.svg" alt="Gamja" className="h-8 w-8" />
            <div className="text-sm font-semibold">Connecting</div>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (phase === 'offline') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#fafafa] p-6 text-[#161616]">
        <Card className="w-full max-w-sm">
          <CardContent className="flex flex-col items-center gap-4 p-8 text-center">
            <img src="/console/assets/brand/mark.svg" alt="Gamja" className="h-8 w-8" />
            <div className="text-sm font-semibold">Connection unavailable</div>
            <Button variant="primary" size="md" onClick={() => void boot()}>
              Try again
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (phase === 'login' || !session) {
    return (
      <LoginView
        authStatus={authStatus}
        locale={locale}
        onLocaleChange={handleLocaleChange}
        onLoginSuccess={enterSession}
        initialError={loginError}
      />
    );
  }

  const resolvedWorkspace: WorkspaceKind =
    workspace === 'admin' && session.is_admin ? 'admin' : 'user';
  const pageTitle = PAGE_TITLES[activePage] ?? 'Gamja';

  return (
    <>
      <ConsoleShell
        session={session}
        workspace={resolvedWorkspace}
        activePage={activePage}
        pageTitle={pageTitle}
        locale={locale}
        onNavigate={(page) => navigate(resolvedWorkspace, page)}
        onWorkspaceChange={handleWorkspaceChange}
        onLocaleChange={handleLocaleChange}
        onSignOut={() => void handleSignOut()}
        onOpenQuickOpen={() => setQuickOpen(true)}
        onOpenDoctor={resolvedWorkspace === 'admin' ? () => setDoctorOpen(true) : undefined}
      >
        <ViewErrorBoundary
          key={`${resolvedWorkspace}:${activePage}`}
          resetKey={`${resolvedWorkspace}:${activePage}`}
          onReset={resolvedWorkspace === 'admin' ? () => void refreshAdminState() : undefined}
        >
          {resolvedWorkspace === 'admin' ? (
            clusterSnapshot ? (
              <>
                {activePage === 'overview' && (
                  <OverviewView
                    snapshot={clusterSnapshot}
                    telemetry={telemetry}
                    csrfToken={session.csrf_token}
                    onOpenDetail={handleOpenDetail}
                    onTriggerAdminOp={(op: ConsoleAdminOp) => void handleTriggerAdminOp(op)}
                    onRefresh={() => void refreshAdminState()}
                  />
                )}
                {activePage === 'topology' && (
                  <TopologyView
                    snapshot={clusterSnapshot}
                    telemetry={telemetry}
                    csrfToken={session.csrf_token}
                    onOpenDetail={handleOpenDetail}
                    onTriggerAdminOp={(op: ConsoleAdminOp) => void handleTriggerAdminOp(op)}
                    onRefresh={() => void refreshAdminState()}
                  />
                )}
                {activePage === 'data' && (
                  <DataView
                    snapshot={clusterSnapshot}
                    telemetry={telemetry}
                    csrfToken={session.csrf_token}
                    onOpenDetail={handleOpenDetail}
                    onTriggerAdminOp={(op: ConsoleAdminOp) => void handleTriggerAdminOp(op)}
                    onRefresh={() => void refreshAdminState()}
                  />
                )}
                {activePage === 'automation' && (
                  <AutomationView
                    snapshot={clusterSnapshot}
                    telemetry={telemetry}
                    csrfToken={session.csrf_token}
                    onOpenDetail={handleOpenDetail}
                    onTriggerAdminOp={(op: ConsoleAdminOp) => void handleTriggerAdminOp(op)}
                    onRefresh={() => void refreshAdminState()}
                  />
                )}
                {activePage === 'security' && (
                  <SecurityView
                    snapshot={clusterSnapshot}
                    telemetry={telemetry}
                    csrfToken={session.csrf_token}
                    onOpenDetail={handleOpenDetail}
                    onTriggerAdminOp={(op: ConsoleAdminOp) => void handleTriggerAdminOp(op)}
                    onRefresh={() => void refreshAdminState()}
                  />
                )}
              </>
            ) : (
              <Card>
                <CardContent className="flex items-center justify-between p-6 text-xs text-[#595959]">
                  <span>Loading cluster snapshot...</span>
                  <Button variant="secondary" size="sm" onClick={() => void refreshAdminState()}>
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
                  selectedBucket={selectedBucket}
                  onSelectBucket={setSelectedBucket}
                  onBucketsLoaded={setUserBuckets}
                />
              )}
              {activePage === 'tables' && (
                <UserTablesView
                  csrfToken={session.csrf_token}
                  locale={locale}
                  selectedTableName={selectedUserTable}
                  onSelectTableName={setSelectedUserTable}
                  onTablesLoaded={setUserTables}
                />
              )}
              {activePage === 'files' && (
                <FilesView
                  csrfToken={session.csrf_token}
                  locale={locale}
                  selectedShareId={selectedShareId}
                  onSelectShareId={setSelectedShareId}
                  onSharesLoaded={setUserShares}
                />
              )}
              {activePage === 'registry' && (
                <RegistryView
                  csrfToken={session.csrf_token}
                  locale={locale}
                  selectedRepo={selectedRepo}
                  onSelectRepo={setSelectedRepo}
                  onReposLoaded={setUserRepos}
                />
              )}
              {activePage === 'volumes' && (
                <UserVolumesView
                  csrfToken={session.csrf_token}
                  locale={locale}
                  selectedVolumeId={selectedVolumeId}
                  onSelectVolumeId={setSelectedVolumeId}
                  onVolumesLoaded={setUserVolumes}
                />
              )}
              {activePage === 'webhooks' && (
                <UserWebhooksView csrfToken={session.csrf_token} locale={locale} />
              )}
              {activePage === 'credentials' && <CredentialsView session={session} locale={locale} />}
            </>
          )}
        </ViewErrorBoundary>
      </ConsoleShell>

      <QuickOpenDialog
        open={quickOpen}
        onOpenChange={setQuickOpen}
        isAdmin={session.is_admin}
        nodes={clusterSnapshot?.agents ?? []}
        tables={clusterSnapshot?.tables ?? []}
        userTables={userTables}
        buckets={userBuckets}
        shares={userShares}
        repos={userRepos}
        volumes={userVolumes}
        onSelectNav={(ws, pg) => {
          if (pg === 'buckets') setSelectedBucket(null);
          if (pg === 'tables') setSelectedUserTable(null);
          if (pg === 'files') setSelectedShareId(null);
          if (pg === 'registry') setSelectedRepo(null);
          if (pg === 'volumes') setSelectedVolumeId(null);
          navigate(ws, pg);
        }}
        onSelectNode={(agent) => {
          navigate('admin', 'topology');
          handleOpenDetail({ kind: 'node', agent });
        }}
        onSelectTable={(table) => {
          navigate('admin', 'data');
          handleOpenDetail({ kind: 'table', table });
        }}
        onSelectUserTable={(tableName) => {
          setSelectedUserTable(tableName);
          navigate('user', 'tables');
        }}
        onSelectBucket={(bucket) => {
          setSelectedBucket(bucket);
          navigate('user', 'buckets');
        }}
        onSelectShare={(shareId) => {
          setSelectedShareId(shareId);
          navigate('user', 'files');
        }}
        onSelectRepo={(repo) => {
          setSelectedRepo(repo);
          navigate('user', 'registry');
        }}
        onSelectVolume={(volumeId) => {
          setSelectedVolumeId(volumeId);
          navigate('user', 'volumes');
        }}
        onOpenDoctor={() => setDoctorOpen(true)}
        onRefresh={() => void refreshAdminState()}
      />

      {session.is_admin && (
        <>
          <DoctorDialog open={doctorOpen} onOpenChange={setDoctorOpen} />

          <DetailSheet
            target={detailTarget}
            open={detailOpen}
            onOpenChange={setDetailOpen}
            onNodeAction={handleDetailNodeAction}
            onTableAction={handleDetailTableAction}
            onAskPilot={isAutopilotActive(autopilotStatus) ? handleAskPilotFromDetail : undefined}
          />

          <GuardedAdminDialog
            open={guardedOpen}
            onOpenChange={setGuardedOpen}
            op={pendingOp}
            preview={pendingPreview}
            csrfToken={session.csrf_token}
            onExecuted={(reply) => {
              toast(`Audit #${reply.audit_seq}: ${reply.detail}`, 'success');
              void refreshAdminState();
            }}
          />

          {resolvedWorkspace === 'admin' && (
            <PilotWidget
              workspace={resolvedWorkspace}
              isAdmin={session.is_admin}
              autopilotStatus={autopilotStatus}
              activeViewLabel={pageTitle}
              attachedTarget={attachedPilotTarget}
              open={pilotOpen}
              onOpenChange={setPilotOpen}
              onClearAttachedTarget={() => setAttachedPilotTarget(null)}
              onAfterAction={() => void refreshAdminState()}
              csrfToken={session.csrf_token}
              locale={locale}
            />
          )}
        </>
      )}
    </>
  );
}

export function App() {
  return (
    <TooltipProvider delayDuration={250}>
      <ToastProvider>
        <ConsoleApp />
      </ToastProvider>
    </TooltipProvider>
  );
}
