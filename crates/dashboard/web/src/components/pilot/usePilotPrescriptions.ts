import * as React from 'react';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { getAutopilotPrescriptions, settle } from '@/lib/api';
import type { AutopilotStatus, DecisionPrescription } from '@/lib/types';
import type { WorkspaceKind } from '@/components/layout/ConsoleShell';

interface UsePilotPrescriptionsArgs {
  open: boolean;
  workspace: WorkspaceKind;
  isAdmin: boolean;
  isConnectedAndConfigured: boolean;
  autopilotStatus: AutopilotStatus | null;
}

export function usePilotPrescriptions({
  open,
  workspace,
  isAdmin,
  isConnectedAndConfigured,
  autopilotStatus,
}: UsePilotPrescriptionsArgs) {
  const [livePrescriptions, setLivePrescriptions] = React.useState<DecisionPrescription[] | null>(
    null,
  );
  const [prescriptionsOpen, setPrescriptionsOpen] = React.useState(true);
  const prescriptionsReq = useLatestRequest();

  React.useEffect(() => {
    if (!open || workspace !== 'admin' || !isAdmin || !isConnectedAndConfigured) {
      prescriptionsReq.invalidate();
      return;
    }
    void prescriptionsReq.run(
      () => getAutopilotPrescriptions(),
      (res) => {
        if (Array.isArray(res?.prescriptions)) {
          setLivePrescriptions(res.prescriptions);
        }
      },
      () => {
        // Keep status-provided prescriptions if endpoint is unavailable.
      },
    );
    return () => {
      prescriptionsReq.invalidate();
    };
  }, [open, workspace, isAdmin, isConnectedAndConfigured, prescriptionsReq]);

  async function refreshPrescriptions() {
    await prescriptionsReq.run(
      () => getAutopilotPrescriptions(),
      (refreshed) => {
        if (Array.isArray(refreshed?.prescriptions)) {
          setLivePrescriptions(refreshed.prescriptions);
        }
      },
      () => {
        // Keep existing prescriptions if refresh fails.
      },
    );
  }

  async function refreshPrescriptionsAfterAnalyze(created?: DecisionPrescription | null) {
    const rxToken = prescriptionsReq.begin();
    const refreshed = await settle(getAutopilotPrescriptions());
    if (!prescriptionsReq.isCurrent(rxToken)) return;

    if (refreshed.ok && Array.isArray(refreshed.value?.prescriptions)) {
      setLivePrescriptions(refreshed.value.prescriptions);
    } else if (created) {
      // Refresh failed or returned nothing: optimistically merge the prescription just created.
      setLivePrescriptions((prev) => {
        const base = prev ?? autopilotStatus?.prescriptions ?? [];
        const deduped = base.filter((item) => item.prescription_id !== created.prescription_id);
        return [created, ...deduped];
      });
    }
  }

  return {
    livePrescriptions,
    prescriptionsOpen,
    setPrescriptionsOpen,
    refreshPrescriptions,
    refreshPrescriptionsAfterAnalyze,
  };
}
