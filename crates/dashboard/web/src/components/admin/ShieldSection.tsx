import * as React from 'react';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { QuarantinedPrincipalsCard } from './shield/QuarantinedPrincipalsCard';
import { ShieldPolicyCard } from './shield/ShieldPolicyCard';
import { ShieldSummaryCards } from './shield/ShieldSummaryCards';
import {
  buildShieldLocalAcknowledgement,
  type GuardedShieldAction,
} from './shield/shieldTypes';
import { useShieldState } from './shield/useShieldState';
import { WormLocksTableCard } from './shield/WormLocksTableCard';

export interface ShieldSectionProps {
  csrfToken: string;
}

export function ShieldSection({ csrfToken }: ShieldSectionProps) {
  const {
    status,
    policyDraft,
    exemptPrincipalsText,
    exemptBucketsText,
    savingPolicy,
    patchPolicyDraft,
    updateExemptPrincipalsText,
    updateExemptBucketsText,
    savePolicy,
    refreshStatus,
    executeGuardedAction,
  } = useShieldState(csrfToken);

  const [pendingAction, setPendingAction] = React.useState<GuardedShieldAction | null>(null);

  const localAcknowledgement = React.useMemo(
    () => buildShieldLocalAcknowledgement(pendingAction),
    [pendingAction],
  );

  async function handleAcknowledge(signal: AbortSignal) {
    if (!pendingAction) return;
    await executeGuardedAction(pendingAction, signal);
  }

  return (
    <div className="space-y-4">
      <ShieldSummaryCards
        alertsTotal={status.suspected_alerts_total}
        activeLocksCount={status.active_worm_locks.length}
        quarantinedCount={status.quarantined_principals.length}
      />

      <ShieldPolicyCard
        policyDraft={policyDraft}
        exemptPrincipalsText={exemptPrincipalsText}
        exemptBucketsText={exemptBucketsText}
        savingPolicy={savingPolicy}
        onPatchPolicy={patchPolicyDraft}
        onChangeExemptPrincipals={updateExemptPrincipalsText}
        onChangeExemptBuckets={updateExemptBucketsText}
        onSavePolicy={() => void savePolicy()}
      />

      <WormLocksTableCard
        locks={status.active_worm_locks}
        onRequestRestore={(lock) => setPendingAction({ kind: 'restore_worm', lock })}
      />

      <QuarantinedPrincipalsCard
        principals={status.quarantined_principals}
        onRequestRelease={(principal) =>
          setPendingAction({ kind: 'release_quarantine', principal })
        }
      />

      {localAcknowledgement && (
        <GuardedAdminDialog
          kind="local_acknowledgement"
          open
          onOpenChange={(open) => {
            if (!open) setPendingAction(null);
          }}
          action={localAcknowledgement.action}
          target={localAcknowledgement.target}
          impact={localAcknowledgement.impact}
          expectedText={localAcknowledgement.expectedText}
          localTimeoutMs={localAcknowledgement.localTimeoutMs}
          onAcknowledge={handleAcknowledge}
          onOutcomeUncertain={() => void refreshStatus()}
        />
      )}
    </div>
  );
}
