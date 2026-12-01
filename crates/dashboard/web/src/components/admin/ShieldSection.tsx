import * as React from 'react';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { QuarantinedPrincipalsCard } from './shield/QuarantinedPrincipalsCard';
import { ShieldPolicyCard } from './shield/ShieldPolicyCard';
import { ShieldSummaryCards } from './shield/ShieldSummaryCards';
import { buildShieldGuardedPreview, type GuardedShieldAction } from './shield/shieldTypes';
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
    executeGuardedAction,
  } = useShieldState(csrfToken);

  const [pendingAction, setPendingAction] = React.useState<GuardedShieldAction | null>(null);

  const guardedPreview = React.useMemo(
    () => buildShieldGuardedPreview(pendingAction),
    [pendingAction],
  );

  async function handleConfirmOverride() {
    if (!pendingAction) return;
    await executeGuardedAction(pendingAction);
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

      <GuardedAdminDialog
        open={pendingAction !== null}
        onOpenChange={(open) => {
          if (!open) setPendingAction(null);
        }}
        op={null}
        preview={guardedPreview}
        csrfToken={csrfToken}
        onConfirmOverride={handleConfirmOverride}
      />
    </div>
  );
}
