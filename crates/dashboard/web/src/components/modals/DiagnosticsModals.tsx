import { QuickOpenDialog } from '@/components/command/QuickOpenDialog';
import type { NavPage, WorkspaceKind } from '@/components/layout/ConsoleShell';
import { isAutopilotActive, PilotWidget } from '@/components/pilot/PilotWidget';
import { DetailSheet } from '@/components/shared/DetailSheet';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import type { AutopilotStatus, ClusterSnapshot, Locale, Session } from '@/lib/types';
import { DoctorDialog } from './diagnostics/DoctorDialog';
import type {
  AdminOverlayController,
  UserInventoryData,
  UserSelectionState,
} from './diagnostics/types';
import { useAdminOverlays } from './diagnostics/useAdminOverlays';

export type { UserSelectionState };
export { useAdminOverlays };

export interface DiagnosticsModalsProps {
  session: Session;
  resolvedWorkspace: WorkspaceKind;
  pageTitle: string;
  locale: Locale;
  clusterSnapshot: ClusterSnapshot | null;
  autopilotStatus: AutopilotStatus | null;
  inventory?: UserInventoryData;
  overlays: AdminOverlayController;
  onNavigate: (workspace: WorkspaceKind, page: NavPage) => void;
  onUpdateSelection?: (patch: Partial<UserSelectionState>) => void;
  onOpExecuted: (auditSeq: number, detail: string) => void;
  onRefreshAdminState: () => void;
}

const EMPTY_INVENTORY: UserInventoryData = {
  buckets: [],
  tables: [],
  shares: [],
  repos: [],
  volumes: [],
};

export function DiagnosticsModals({
  session,
  resolvedWorkspace,
  pageTitle,
  locale,
  clusterSnapshot,
  autopilotStatus,
  inventory = EMPTY_INVENTORY,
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
          if (pg === 'buckets') onUpdateSelection?.({ bucket: null });
          if (pg === 'tables') onUpdateSelection?.({ tableName: null });
          if (pg === 'files') onUpdateSelection?.({ shareId: null });
          if (pg === 'registry') onUpdateSelection?.({ repo: null });
          if (pg === 'volumes') onUpdateSelection?.({ volumeId: null });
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
          onUpdateSelection?.({ tableName });
          onNavigate('user', 'tables');
        }}
        onSelectBucket={(bucket) => {
          onUpdateSelection?.({ bucket });
          onNavigate('user', 'buckets');
        }}
        onSelectShare={(shareId) => {
          onUpdateSelection?.({ shareId });
          onNavigate('user', 'files');
        }}
        onSelectRepo={(repo) => {
          onUpdateSelection?.({ repo });
          onNavigate('user', 'registry');
        }}
        onSelectVolume={(volumeId) => {
          onUpdateSelection?.({ volumeId });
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
