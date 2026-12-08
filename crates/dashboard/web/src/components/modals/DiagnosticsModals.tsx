import { AdminQuickOpenDialog } from '@/components/command/AdminQuickOpenDialog';
import type { AdminPage } from '@/components/layout/ConsoleShell';
import { isAutopilotActive, PilotWidget } from '@/components/pilot/PilotWidget';
import { DetailSheet } from '@/components/shared/DetailSheet';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import type { AutopilotStatus, ClusterSnapshot, Locale, Session } from '@/lib/types';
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
  overlays: AdminOverlayController;
  onNavigate: (page: AdminPage) => void;
  onOpExecuted: (auditSeq: number, detail: string) => void;
  onRefreshAdminState: () => void;
}

export function DiagnosticsModals({
  session,
  pageTitle,
  locale,
  clusterSnapshot,
  autopilotStatus,
  overlays,
  onNavigate,
  onOpExecuted,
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

          <GuardedAdminDialog
            open={overlays.guardedOpen}
            onOpenChange={overlays.setGuardedOpen}
            op={overlays.pendingOp}
            preview={overlays.pendingPreview}
            csrfToken={session.csrf_token}
            onExecuted={(reply) => onOpExecuted(reply.audit_seq, reply.detail)}
          />

          <PilotWidget
            workspace="admin"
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
        </>
      )}
    </>
  );
}
