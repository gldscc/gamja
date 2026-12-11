import { AdminQuickOpenDialog } from '@/components/command/AdminQuickOpenDialog';
import type { AdminPage } from '@/components/layout/consoleNav';
import { isAutopilotActive, PilotWidget } from '@/components/pilot/PilotWidget';
import { DetailSheet } from '@/components/shared/DetailSheet';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import type { SyncState } from '@/hooks/useConsolePolling';
import type {
  AdminOpExecuteReply,
  AutopilotStatus,
  ClusterSnapshot,
  Locale,
  Session,
} from '@/lib/types';
import { DoctorDialog } from './diagnostics/DoctorDialog';
import type { AdminOverlayController } from './diagnostics/types';
import { useAdminOverlays } from './diagnostics/useAdminOverlays';

export { useAdminOverlays };

export interface DiagnosticsModalsProps {
  session: Session;
  pageTitle: string;
  locale: Locale;
  clusterSnapshot: ClusterSnapshot | null;
  autopilotStatus: AutopilotStatus | null;
  autopilotSync?: SyncState;
  overlays: AdminOverlayController;
  onNavigate: (page: AdminPage) => void;
  onOpExecuted: (reply: AdminOpExecuteReply) => void;
  onOpOutcomeUncertain?: () => void;
  onRefreshAdminState: () => void | Promise<void>;
}

export function DiagnosticsModals({
  session,
  pageTitle,
  locale,
  clusterSnapshot,
  autopilotStatus,
  autopilotSync,
  overlays,
  onNavigate,
  onOpExecuted,
  onOpOutcomeUncertain,
  onRefreshAdminState,
}: DiagnosticsModalsProps) {
  return (
    <>
      <AdminQuickOpenDialog
        open={overlays.quickOpen}
        onOpenChange={overlays.setQuickOpen}
        nodes={clusterSnapshot?.agents ?? []}
        tables={clusterSnapshot?.tables ?? []}
        onSelectNav={onNavigate}
        onSelectNode={(agent) => {
          onNavigate('topology');
          overlays.openDetail({ kind: 'node', agent });
        }}
        onSelectTable={(table) => {
          onNavigate('data');
          overlays.openDetail({ kind: 'table', table });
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

          {overlays.pendingOp && overlays.pendingPreview && (
            <GuardedAdminDialog
              kind="server_confirmation"
              open={overlays.guardedOpen}
              onOpenChange={overlays.setGuardedOpen}
              op={overlays.pendingOp}
              preview={overlays.pendingPreview}
              csrfToken={session.csrf_token}
              onExecuted={onOpExecuted}
              onOutcomeUncertain={onOpOutcomeUncertain ?? (() => void onRefreshAdminState())}
            />
          )}

          <PilotWidget
            workspace="admin"
            isAdmin={session.is_admin}
            autopilotStatus={autopilotStatus}
            autopilotSync={autopilotSync}
            activeViewLabel={pageTitle}
            attachedTarget={overlays.attachedPilotTarget}
            open={overlays.pilotOpen}
            onOpenChange={overlays.setPilotOpen}
            onClearAttachedTarget={overlays.clearAttachedPilotTarget}
            onAfterAction={onRefreshAdminState}
            csrfToken={session.csrf_token}
            locale={locale}
          />
        </>
      )}
    </>
  );
}
