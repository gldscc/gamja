import { t } from '@/lib/i18n';
import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  getShieldStatus,
  restoreShieldWorm,
  toError,
  unquarantineShieldPrincipal,
  updateShieldPolicy,
} from '@/lib/api';
import type { ShieldPolicy, ShieldStatusReply } from '@/lib/types';
import {
  DEFAULT_SHIELD_POLICY,
  normalizeShieldPolicy,
  parseExemptList,
  type GuardedShieldAction,
  type ShieldLocalAcknowledgement,
} from './shieldTypes';

type ShieldTarget = Pick<ShieldLocalAcknowledgement, 'action' | 'target'>;
export type UnreconciledShieldTarget = ShieldTarget & { outcome: 'acknowledged' | 'uncertain' };

export function useShieldState(csrfToken: string) {
  const { toast } = useToast();
  const [status, setStatus] = React.useState<ShieldStatusReply>({
    policy: DEFAULT_SHIELD_POLICY,
    active_worm_locks: [],
    quarantined_principals: [],
    suspected_alerts_total: 0,
  });
  // Placeholder status is not an authoritative baseline for a full policy write.
  const [policyDraft, setPolicyDraft] = React.useState<ShieldPolicy | null>(null);
  const [exemptPrincipalsText, setExemptPrincipalsText] = React.useState('');
  const [exemptBucketsText, setExemptBucketsText] = React.useState('');
  const [savingPolicy, setSavingPolicy] = React.useState(false);
  const [unreconciledTargets, setUnreconciledTargets] = React.useState<UnreconciledShieldTarget[]>([]);
  const [statusError, setStatusError] = React.useState<Error | null>(null);
  const [statusUpdatedAt, setStatusUpdatedAt] = React.useState<number | null>(null);
  const [refreshingStatus, setRefreshingStatus] = React.useState(false);
  const statusReq = useLatestRequest();
  const draftRevision = React.useRef({ version: 0, dirty: false });

  const syncPolicyDraft = React.useCallback((nextPolicy: ShieldPolicy) => {
    const normalized = normalizeShieldPolicy(nextPolicy);
    setPolicyDraft(normalized);
    setExemptPrincipalsText(normalized.exempt_principals.join(', '));
    setExemptBucketsText(normalized.exempt_buckets.join(', '));
  }, []);

  const refreshStatus = React.useCallback(async () => {
    const requestedDraftVersion = draftRevision.current.version;
    setRefreshingStatus(true);
    await statusReq.run(
      () => getShieldStatus(),
      (next) => {
        const normalizedPolicy = normalizeShieldPolicy(next.policy);
        setStatus({ ...next, policy: normalizedPolicy });
        // A status read observes the server, not the operator's unsaved draft.
        if (!draftRevision.current.dirty && draftRevision.current.version === requestedDraftVersion) {
          syncPolicyDraft(normalizedPolicy);
        }
        setStatusUpdatedAt(Date.now());
        setStatusError(null);
        // Only a successful, current read can reconcile guarded targets.
        setUnreconciledTargets([]);
      },
      (err) => setStatusError(toError(err)),
      () => setRefreshingStatus(false),
    );
  }, [statusReq, syncPolicyDraft]);

  React.useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  const reconcileGuardedAction = React.useCallback(
    ({ action, target }: ShieldTarget, outcome: UnreconciledShieldTarget['outcome']) => {
      setUnreconciledTargets((prev) => [...prev, { action, target, outcome }]);
      // Supersede any read that started before the mutation settled.
      void refreshStatus();
    },
    [refreshStatus],
  );

  const hasPolicyDraft = policyDraft !== null;
  const markDraftEdited = React.useCallback(() => {
    if (!hasPolicyDraft) return false;
    draftRevision.current = { version: draftRevision.current.version + 1, dirty: true };
    return true;
  }, [hasPolicyDraft]);

  const patchPolicyDraft = React.useCallback((patch: Partial<ShieldPolicy>) => {
    if (!markDraftEdited()) return;
    setPolicyDraft((prev) => prev && { ...prev, ...patch });
  }, [markDraftEdited]);

  const updateExemptPrincipalsText = React.useCallback((raw: string) => {
    if (!markDraftEdited()) return;
    setExemptPrincipalsText(raw);
    setPolicyDraft((prev) => prev && { ...prev, exempt_principals: parseExemptList(raw) });
  }, [markDraftEdited]);

  const updateExemptBucketsText = React.useCallback((raw: string) => {
    if (!markDraftEdited()) return;
    setExemptBucketsText(raw);
    setPolicyDraft((prev) => prev && { ...prev, exempt_buckets: parseExemptList(raw) });
  }, [markDraftEdited]);

  const savePolicy = React.useCallback(async () => {
    if (!policyDraft) return;
    const submittedDraftVersion = draftRevision.current.version;
    setSavingPolicy(true);
    try {
      const nextPolicy: ShieldPolicy = {
        ...policyDraft,
        exempt_principals: parseExemptList(exemptPrincipalsText),
        exempt_buckets: parseExemptList(exemptBucketsText),
      };
      const saved = normalizeShieldPolicy(await updateShieldPolicy(nextPolicy, csrfToken));
      if (draftRevision.current.version === submittedDraftVersion) {
        syncPolicyDraft(saved);
        draftRevision.current.dirty = false;
      }
      // A read started before this write must not overwrite the saved draft.
      draftRevision.current.version += 1;
      setStatus((prev) => ({ ...prev, policy: saved }));
      toast(t('shield.toast_saved'), 'success');
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('shield.toast_save_failed_status', { status: err.status })
          : t('shield.toast_save_failed'),
        'error',
      );
    } finally {
      setSavingPolicy(false);
    }
  }, [policyDraft, exemptPrincipalsText, exemptBucketsText, csrfToken, syncPolicyDraft, toast]);

  const executeGuardedAction = React.useCallback(
    async (action: GuardedShieldAction, signal?: AbortSignal) => {
      if (action.kind === 'restore_worm') {
        const { lock } = action;
        await restoreShieldWorm(
          {
            lock_id: lock.lock_id,
            target_scope: lock.scope,
            target_generation: lock.base_generation,
            reason: 'operator-approved WORM rollback from SecurityView',
          },
          csrfToken,
          { signal },
        );
      } else {
        const { principal } = action;
        await unquarantineShieldPrincipal(principal.principal_id, csrfToken, { signal });
      }
    },
    [csrfToken],
  );

  const onGuardedActionAcknowledged = React.useCallback(
    (acknowledgement: ShieldTarget) => {
      reconcileGuardedAction(acknowledgement, 'acknowledged');
      if (acknowledgement.action === 'RestoreWormSnapshot') {
        toast(t('shield.toast_restored', { lock: acknowledgement.target }), 'success');
      } else {
        toast(t('shield.toast_released', { principal: acknowledgement.target }), 'success');
      }
    },
    [toast, reconcileGuardedAction],
  );

  return {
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
    unreconciledTargets,
    reconcileGuardedAction,
    executeGuardedAction,
    onGuardedActionAcknowledged,
  };
}
