import { t } from '@/lib/i18n';
import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  getShieldStatus,
  restoreShieldWorm,
  unquarantineShieldPrincipal,
  updateShieldPolicy,
} from '@/lib/api';
import type { ShieldPolicy, ShieldStatusReply } from '@/lib/types';
import {
  DEFAULT_SHIELD_POLICY,
  normalizeShieldPolicy,
  parseExemptList,
  type GuardedShieldAction,
} from './shieldTypes';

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
  const statusReq = useLatestRequest();

  const syncPolicyDraft = React.useCallback((nextPolicy: ShieldPolicy) => {
    const normalized = normalizeShieldPolicy(nextPolicy);
    setPolicyDraft(normalized);
    setExemptPrincipalsText(normalized.exempt_principals.join(', '));
    setExemptBucketsText(normalized.exempt_buckets.join(', '));
  }, []);

  const refreshStatus = React.useCallback(async () => {
    await statusReq.run(
      () => getShieldStatus(),
      (next) => {
        const normalizedPolicy = normalizeShieldPolicy(next.policy);
        setStatus({ ...next, policy: normalizedPolicy });
        syncPolicyDraft(normalizedPolicy);
      },
      () => {
        // Keep default/last state if shield status endpoint is unavailable.
      },
    );
  }, [statusReq, syncPolicyDraft]);

  React.useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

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
        toast(t('shield.toast_restored', { lock: lock.lock_id }), 'success');
      } else {
        const { principal } = action;
        await unquarantineShieldPrincipal(principal.principal_id, csrfToken, { signal });
        toast(t('shield.toast_released', { principal: principal.principal_id }), 'success');
      }
      await refreshStatus();
    },
    [csrfToken, toast, refreshStatus],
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
    executeGuardedAction,
  };
}
