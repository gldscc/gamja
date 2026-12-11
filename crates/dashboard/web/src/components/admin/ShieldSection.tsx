import * as React from 'react';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { QuarantinedPrincipalsCard } from './shield/QuarantinedPrincipalsCard';
import { ShieldPolicyCard } from './shield/ShieldPolicyCard';
import { ShieldSummaryCards } from './shield/ShieldSummaryCards';
import {
  buildShieldLocalAcknowledgement,
  type GuardedShieldAction,
  type ShieldLocalAcknowledgement,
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
    statusError,
    statusUpdatedAt,
    refreshingStatus,
    uncertainTargets,
    reconcileGuardedAction,
    executeGuardedAction,
    onGuardedActionAcknowledged,
  } = useShieldState(csrfToken);

  const [pending, setPending] = React.useState<{
    action: GuardedShieldAction;
    acknowledgement: ShieldLocalAcknowledgement;
    outcomeUncertain: boolean;
  } | null>(null);

  function requestAction(action: GuardedShieldAction) {
    const acknowledgement = buildShieldLocalAcknowledgement(action);
    if (!acknowledgement) return;
    // A confirmation reopened against stale data stays blocked. After a fresh
    // read the operator must reselect the target from the authoritative table.
    const outcomeUncertain = uncertainTargets.some(
      (entry) => entry.action === acknowledgement.action && entry.target === acknowledgement.target,
    );
    setPending({ action, acknowledgement, outcomeUncertain });
  }

  return (
    <div className="space-y-4">
      {statusError && (
        <StaleNotice
          error={statusError}
          subject={t('shield.title')}
          updatedAt={statusUpdatedAt}
          onRetry={uncertainTargets.length === 0 ? () => void refreshStatus() : undefined}
          retrying={refreshingStatus}
        />
      )}
      {uncertainTargets.length > 0 && (
        <div role="alert" className="rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn-strong">
          <p>{t('op.err_local_timeout')}</p>
          <ul className="my-2 list-inside list-disc font-code">
            {uncertainTargets.map(({ action, target }) => (
              <li key={JSON.stringify([action, target])}>{action}: {target}</li>
            ))}
          </ul>
          <Button
            size="sm"
            variant="secondary"
            disabled={refreshingStatus}
            onClick={() => void refreshStatus()}
          >
            {t('nav.refresh')}
          </Button>
        </div>
      )}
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
        onRequestRestore={(lock) => requestAction({ kind: 'restore_worm', lock })}
      />

      <QuarantinedPrincipalsCard
        principals={status.quarantined_principals}
        onRequestRelease={(principal) =>
          requestAction({ kind: 'release_quarantine', principal })
        }
      />

      {pending && (
        <GuardedAdminDialog
          kind="local_acknowledgement"
          open
          onOpenChange={(open) => {
            if (!open) setPending(null);
          }}
          action={pending.acknowledgement.action}
          target={pending.acknowledgement.target}
          impact={pending.acknowledgement.impact}
          expectedText={pending.acknowledgement.expectedText}
          localTimeoutMs={pending.acknowledgement.localTimeoutMs}
          outcomeUncertain={pending.outcomeUncertain}
          onAcknowledge={(signal) => executeGuardedAction(pending.action, signal)}
          onAcknowledged={() => onGuardedActionAcknowledged(pending.action)}
          onOutcomeUncertain={() => reconcileGuardedAction(pending.acknowledgement)}
        />
      )}
    </div>
  );
}
