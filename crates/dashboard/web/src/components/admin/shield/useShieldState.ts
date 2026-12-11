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

type UncertainShieldTarget = Pick<ShieldLocalAcknowledgement, 'action' | 'target'>;

export function useShieldState(csrfToken: string) {
  const { toast } = useToast();
  const [status, setStatus] = React.useState<ShieldStatusReply>({
    policy: DEFAULT_SHIELD_POLICY,
    active_worm_locks: [],
    quarantined_principals: [],
    suspected_alerts_total: 0,
  });
  const [policyDraft, setPolicyDraft] = React.useState<ShieldPolicy>(DEFAULT_SHIELD_POLICY);
  const [exemptPrincipalsText, setExemptPrincipalsText] = React.useState('');
  const [exemptBucketsText, setExemptBucketsText] = React.useState('');
  const [savingPolicy, setSavingPolicy] = React.useState(false);
  const [uncertainTargets, setUncertainTargets] = React.useState<UncertainShieldTarget[]>([]);
  const [statusError, setStatusError] = React.useState<Error | null>(null);
  const [statusUpdatedAt, setStatusUpdatedAt] = React.useState<number | null>(null);
  const [refreshingStatus, setRefreshingStatus] = React.useState(false);
  const statusReq = useLatestRequest();

  const syncPolicyDraft = React.useCallback((nextPolicy: ShieldPolicy) => {
    const normalized = normalizeShieldPolicy(nextPolicy);
    setPolicyDraft(normalized);
    setExemptPrincipalsText(normalized.exempt_principals.join(', '));
    setExemptBucketsText(normalized.exempt_buckets.join(', '));
  }, []);

  const refreshStatus = React.useCallback(async () => {
    setRefreshingStatus(true);
    await statusReq.run(
      () => getShieldStatus(),
      (next) => {
        const normalizedPolicy = normalizeShieldPolicy(next.policy);
        setStatus({ ...next, policy: normalizedPolicy });
        syncPolicyDraft(normalizedPolicy);
        setStatusUpdatedAt(Date.now());
        setStatusError(null);
        // Only a successful, current read can reconcile uncertain targets.
        setUncertainTargets([]);
      },
      (err) => setStatusError(toError(err)),
      () => setRefreshingStatus(false),
    );
  }, [statusReq, syncPolicyDraft]);

  React.useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  const reconcileGuardedAction = React.useCallback(
    ({ action, target }: UncertainShieldTarget) => {
      setUncertainTargets((prev) => [...prev, { action, target }]);
      // Supersede any read that started before the uncertain mutation settled.
      void refreshStatus();
    },
    [refreshStatus],
  );

  const patchPolicyDraft = React.useCallback((patch: Partial<ShieldPolicy>) => {
    setPolicyDraft((prev) => ({ ...prev, ...patch }));
  }, []);

  const updateExemptPrincipalsText = React.useCallback((raw: string) => {
    setExemptPrincipalsText(raw);
    setPolicyDraft((prev) => ({ ...prev, exempt_principals: parseExemptList(raw) }));
  }, []);

  const updateExemptBucketsText = React.useCallback((raw: string) => {
    setExemptBucketsText(raw);
    setPolicyDraft((prev) => ({ ...prev, exempt_buckets: parseExemptList(raw) }));
  }, []);

  const savePolicy = React.useCallback(async () => {
    setSavingPolicy(true);
    try {
      const nextPolicy: ShieldPolicy = {
        ...policyDraft,
        exempt_principals: parseExemptList(exemptPrincipalsText),
        exempt_buckets: parseExemptList(exemptBucketsText),
      };
      const saved = normalizeShieldPolicy(await updateShieldPolicy(nextPolicy, csrfToken));
      syncPolicyDraft(saved);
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
    (action: GuardedShieldAction) => {
      if (action.kind === 'restore_worm') {
        toast(t('shield.toast_restored', { lock: action.lock.lock_id }), 'success');
      } else {
        toast(t('shield.toast_released', { principal: action.principal.principal_id }), 'success');
      }
      void refreshStatus();
    },
    [toast, refreshStatus],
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
    uncertainTargets,
    reconcileGuardedAction,
    executeGuardedAction,
    onGuardedActionAcknowledged,
  };
}
