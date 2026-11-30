import * as React from 'react';
import { AlertCircle, CheckCircle2, RefreshCw, ShieldAlert, Stethoscope } from 'lucide-react';
import { QuickOpenDialog } from '@/components/command/QuickOpenDialog';
import type { NavPage, WorkspaceKind } from '@/components/layout/ConsoleShell';
import { isAutopilotActive, PilotWidget } from '@/components/pilot/PilotWidget';
import { DetailSheet, type DetailNodeAction, type DetailTarget } from '@/components/shared/DetailSheet';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import type { ToastTone } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { ApiError, getOpsDoctor, getOpsPreflight, previewAdminOp } from '@/lib/api';
import { isAbortError } from '@/lib/polling';
import type {
  AdminOpPreviewReply,
  AutopilotContext,
  AutopilotStatus,
  ClusterSnapshot,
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

export interface UserSelectionState {
  bucket: string | null;
  tableName: string | null;
  shareId: string | null;
  repo: string | null;
  volumeId: string | null;
}

export interface UserInventoryData {
  buckets: string[];
  tables: TableOverviewView[];
  shares: ShareInfo[];
  repos: string[];
  volumes: UserVolume[];
}

export interface AdminOverlayController {
  quickOpen: boolean;
  setQuickOpen: React.Dispatch<React.SetStateAction<boolean>>;
  doctorOpen: boolean;
  setDoctorOpen: React.Dispatch<React.SetStateAction<boolean>>;
  detailTarget: DetailTarget | null;
  detailOpen: boolean;
  setDetailOpen: React.Dispatch<React.SetStateAction<boolean>>;
  guardedOpen: boolean;
  setGuardedOpen: React.Dispatch<React.SetStateAction<boolean>>;
  pendingOp: ConsoleAdminOp | null;
  pendingPreview: AdminOpPreviewReply | null;
  pilotOpen: boolean;
  setPilotOpen: React.Dispatch<React.SetStateAction<boolean>>;
  attachedPilotTarget: AutopilotContext | null;
  clearAttachedPilotTarget: () => void;
  resetPilotOverlays: () => void;
  openDetail: (target: DetailTarget) => void;
  triggerAdminOp: (op: ConsoleAdminOp) => Promise<void>;
  handleDetailNodeAction: (action: DetailNodeAction, targetId: string) => void;
  handleDetailTableAction: (
    action: 'table_split_partition' | 'table_compact_vectors',
    table: TableOverviewView,
  ) => void;
  handleAskPilotFromDetail: (context: AutopilotContext) => void;
}

export function useAdminOverlays({
  session,
  enabled,
  onToast,
}: {
  session: Session | null;
  enabled: boolean;
  onToast: (message: string, tone?: ToastTone) => void;
}): AdminOverlayController {
  const [quickOpen, setQuickOpen] = React.useState(false);
  const [doctorOpen, setDoctorOpen] = React.useState(false);
  const [detailTarget, setDetailTarget] = React.useState<DetailTarget | null>(null);
  const [detailOpen, setDetailOpen] = React.useState(false);
  const [pendingOp, setPendingOp] = React.useState<ConsoleAdminOp | null>(null);
  const [pendingPreview, setPendingPreview] = React.useState<AdminOpPreviewReply | null>(null);
  const [guardedOpen, setGuardedOpen] = React.useState(false);
  const [pilotOpen, setPilotOpen] = React.useState(false);
  const [attachedPilotTarget, setAttachedPilotTarget] = React.useState<AutopilotContext | null>(null);

  React.useEffect(() => {
    if (!enabled) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && (event.key ?? '').toLowerCase() === 'k') {
        event.preventDefault();
        setQuickOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [enabled]);

  const triggerAdminOp = React.useCallback(
    async (op: ConsoleAdminOp) => {
      if (!session) return;
      try {
        const preview = await previewAdminOp(op, session.csrf_token);
        setPendingOp(op);
        setPendingPreview(preview);
        setGuardedOpen(true);
      } catch (err) {
        onToast(
          err instanceof ApiError && (err.status === 401 || err.status === 403)
            ? 'Administrator authorization required.'
            : 'Failed to prepare operation preview.',
          'error',
        );
      }
    },
    [onToast, session],
  );

  const openDetail = React.useCallback((target: DetailTarget) => {
    setDetailTarget(target);
    setDetailOpen(true);
  }, []);

  const handleDetailNodeAction = React.useCallback(
    (action: DetailNodeAction, targetId: string) => {
      setDetailOpen(false);
      void triggerAdminOp(buildAdminOpFromDetail(action, targetId));
    },
    [triggerAdminOp],
  );

  const handleDetailTableAction = React.useCallback(
    (action: 'table_split_partition' | 'table_compact_vectors', table: TableOverviewView) => {
      setDetailOpen(false);
      void triggerAdminOp(
        action === 'table_split_partition'
          ? {
              action: 'table_split_partition',
              table: table.name,
              partition_id: table.partitions[0]?.partition_id ?? 0,
              expected_epoch: table.directory_epoch,
            }
          : {
              action: 'table_compact_vectors',
              table: table.name,
              index_name: table.vector_indexes[0]?.name ?? '',
            },
      );
    },
    [triggerAdminOp],
  );

  const handleAskPilotFromDetail = React.useCallback((context: AutopilotContext) => {
    setDetailOpen(false);
    setAttachedPilotTarget(context);
    setPilotOpen(true);
  }, []);

  const clearAttachedPilotTarget = React.useCallback(() => setAttachedPilotTarget(null), []);
  const resetPilotOverlays = React.useCallback(() => {
    setPilotOpen(false);
    setAttachedPilotTarget(null);
  }, []);

  return {
    quickOpen,
    setQuickOpen,
    doctorOpen,
    setDoctorOpen,
    detailTarget,
    detailOpen,
    setDetailOpen,
    guardedOpen,
    setGuardedOpen,
    pendingOp,
    pendingPreview,
    pilotOpen,
    setPilotOpen,
    attachedPilotTarget,
    clearAttachedPilotTarget,
    resetPilotOverlays,
    openDetail,
    triggerAdminOp,
    handleDetailNodeAction,
    handleDetailTableAction,
    handleAskPilotFromDetail,
  };
}

export function buildAdminOpFromDetail(action: DetailNodeAction, targetId: string): ConsoleAdminOp {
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

export function DoctorDialog({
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
  const diagGuardRef = React.useRef<{ seq: number; controller: AbortController | null }>({
    seq: 0,
    controller: null,
  });

  const cancelDiagnostics = React.useCallback(() => {
    diagGuardRef.current.seq += 1;
    diagGuardRef.current.controller?.abort();
    diagGuardRef.current.controller = null;
  }, []);

  const runDiagnostics = React.useCallback(async () => {
    diagGuardRef.current.controller?.abort();
    const controller = new AbortController();
    const seq = ++diagGuardRef.current.seq;
    diagGuardRef.current.controller = controller;
    const isCurrent = () => seq === diagGuardRef.current.seq && !controller.signal.aborted;

    setLoading(true);
    setError('');
    try {
      const [docRes, preRes] = await Promise.all([
        getOpsDoctor({ signal: controller.signal }),
        getOpsPreflight({ signal: controller.signal }).catch((err) => {
          if (isAbortError(err) || controller.signal.aborted) throw err;
          return null;
        }),
      ]);
      if (!isCurrent()) return;
      setDoctor(docRes);
      setPreflight(preRes);
    } catch (err) {
      if (!isCurrent() || isAbortError(err)) return;
      setError('Diagnostics unavailable.');
    } finally {
      if (isCurrent()) {
        setLoading(false);
      }
    }
  }, []);

  React.useEffect(() => {
    if (open) {
      void runDiagnostics();
    } else {
      cancelDiagnostics();
    }
    return () => cancelDiagnostics();
  }, [open, runDiagnostics, cancelDiagnostics]);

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

export interface DiagnosticsModalsProps {
  session: Session;
  resolvedWorkspace: WorkspaceKind;
  pageTitle: string;
  locale: Locale;
  clusterSnapshot: ClusterSnapshot | null;
  autopilotStatus: AutopilotStatus | null;
  inventory: UserInventoryData;
  overlays: AdminOverlayController;
  onNavigate: (workspace: WorkspaceKind, page: NavPage) => void;
  onUpdateSelection: (patch: Partial<UserSelectionState>) => void;
  onOpExecuted: (auditSeq: number, detail: string) => void;
  onRefreshAdminState: () => void;
}

export function DiagnosticsModals({
  session,
  resolvedWorkspace,
  pageTitle,
  locale,
  clusterSnapshot,
  autopilotStatus,
  inventory,
  overlays,
  onNavigate,
  onUpdateSelection,
  onOpExecuted,
  onRefreshAdminState,
}: DiagnosticsModalsProps) {
  return (
    <>
      <QuickOpenDialog
        open={overlays.quickOpen}
        onOpenChange={overlays.setQuickOpen}
        isAdmin={session.is_admin}
        nodes={clusterSnapshot?.agents ?? []}
        tables={clusterSnapshot?.tables ?? []}
        userTables={inventory.tables}
        buckets={inventory.buckets}
        shares={inventory.shares}
        repos={inventory.repos}
        volumes={inventory.volumes}
        onSelectNav={(ws, pg) => {
          if (pg === 'buckets') onUpdateSelection({ bucket: null });
          if (pg === 'tables') onUpdateSelection({ tableName: null });
          if (pg === 'files') onUpdateSelection({ shareId: null });
          if (pg === 'registry') onUpdateSelection({ repo: null });
          if (pg === 'volumes') onUpdateSelection({ volumeId: null });
          onNavigate(ws, pg);
        }}
        onSelectNode={(agent) => {
          onNavigate('admin', 'topology');
          overlays.openDetail({ kind: 'node', agent });
        }}
        onSelectTable={(table) => {
          onNavigate('admin', 'data');
          overlays.openDetail({ kind: 'table', table });
        }}
        onSelectUserTable={(tableName) => {
          onUpdateSelection({ tableName });
          onNavigate('user', 'tables');
        }}
        onSelectBucket={(bucket) => {
          onUpdateSelection({ bucket });
          onNavigate('user', 'buckets');
        }}
        onSelectShare={(shareId) => {
          onUpdateSelection({ shareId });
          onNavigate('user', 'files');
        }}
        onSelectRepo={(repo) => {
          onUpdateSelection({ repo });
          onNavigate('user', 'registry');
        }}
        onSelectVolume={(volumeId) => {
          onUpdateSelection({ volumeId });
          onNavigate('user', 'volumes');
        }}
        onOpenDoctor={() => overlays.setDoctorOpen(true)}
        onRefresh={onRefreshAdminState}
      />

      {session.is_admin && (
        <>
          <DoctorDialog open={overlays.doctorOpen} onOpenChange={overlays.setDoctorOpen} />

          <DetailSheet
            target={overlays.detailTarget}
            open={overlays.detailOpen}
            onOpenChange={overlays.setDetailOpen}
            onNodeAction={overlays.handleDetailNodeAction}
            onTableAction={overlays.handleDetailTableAction}
            onAskPilot={
              isAutopilotActive(autopilotStatus) ? overlays.handleAskPilotFromDetail : undefined
            }
          />

          <GuardedAdminDialog
            open={overlays.guardedOpen}
            onOpenChange={overlays.setGuardedOpen}
            op={overlays.pendingOp}
            preview={overlays.pendingPreview}
            csrfToken={session.csrf_token}
            onExecuted={(reply) => onOpExecuted(reply.audit_seq, reply.detail)}
          />

          {resolvedWorkspace === 'admin' && (
            <PilotWidget
              workspace={resolvedWorkspace}
              isAdmin={session.is_admin}
              autopilotStatus={autopilotStatus}
              activeViewLabel={pageTitle}
              attachedTarget={overlays.attachedPilotTarget}
              open={overlays.pilotOpen}
              onOpenChange={overlays.setPilotOpen}
              onClearAttachedTarget={overlays.clearAttachedPilotTarget}
              onAfterAction={onRefreshAdminState}
              csrfToken={session.csrf_token}
              locale={locale}
            />
          )}
        </>
      )}
    </>
  );
}
