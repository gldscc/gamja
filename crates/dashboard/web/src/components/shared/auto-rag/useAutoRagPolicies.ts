import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useResource } from '@/hooks/useResource';
import {
  ApiError,
  deleteAdminAutoRag,
  deleteUserAutoRag,
  listAdminAutoRag,
  listUserAutoRag,
  replayAdminAutoRagDlq,
  replayUserAutoRagDlq,
  upsertAdminAutoRag,
  upsertUserAutoRag,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type { CreateAutoRagPolicyRequest } from '@/lib/types';

function policyKey(scope: 'user' | 'admin', bucket: string | null): string {
  return JSON.stringify([scope, bucket]);
}

function affectedPolicyKeys(
  scope: 'user' | 'admin',
  bucket: string,
  previousBucket?: string,
): string[] {
  const keys = [policyKey(scope, null), policyKey(scope, bucket)];
  if (previousBucket && previousBucket !== bucket) keys.push(policyKey(scope, previousBucket));
  return keys;
}

export function useAutoRagPolicies({
  scope,
  csrfToken,
  defaultBucket,
  refreshSignal,
}: {
  scope: 'user' | 'admin';
  csrfToken: string;
  defaultBucket: string | null;
  refreshSignal: number;
}) {
  const { toast } = useToast();
  // Serialize server mutations across the mounted panel's scope transitions.
  const [busy, setBusy] = React.useState(false);
  const policies = useResource(
    () => (scope === 'admin' ? listAdminAutoRag : listUserAutoRag)(defaultBucket ?? undefined),
    [refreshSignal],
    { key: policyKey(scope, defaultBucket) },
  );
  const resourceScope = policies.scope;
  const rows = policies.data;

  const savePolicy = React.useCallback(
    async (payload: CreateAutoRagPolicyRequest): Promise<boolean> => {
      if (busy) return false;
      const previous = rows?.find((row) => row.policy.policy_id === payload.policy_id);
      setBusy(true);
      try {
        if (scope === 'admin') {
          await upsertAdminAutoRag(payload, csrfToken);
        } else {
          await upsertUserAutoRag(payload, csrfToken);
        }
        toast(t('autorag.toast_saved', { id: payload.policy_id }), 'success');
        await resourceScope.invalidate(
          affectedPolicyKeys(scope, payload.source_bucket, previous?.policy.source_bucket),
        );
        return true;
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) {
          toast(t('autorag.toast_save_denied'), 'error');
        } else {
          toast(
            err instanceof ApiError
              ? t('autorag.toast_save_failed_status', { status: err.status })
              : t('autorag.toast_save_failed'),
            'error',
          );
        }
        return false;
      } finally {
        setBusy(false);
      }
    },
    [busy, scope, csrfToken, toast, resourceScope, rows],
  );

  const deletePolicy = React.useCallback(
    async (id: string) => {
      const policy = rows?.find((row) => row.policy.policy_id === id)?.policy;
      if (busy || !policy) return;
      setBusy(true);
      try {
        if (scope === 'admin') {
          await deleteAdminAutoRag(id, csrfToken);
        } else {
          await deleteUserAutoRag(id, csrfToken);
        }
        toast(t('autorag.toast_deleted', { id }), 'success');
        await resourceScope.invalidate(affectedPolicyKeys(scope, policy.source_bucket));
      } catch (err) {
        toast(
          err instanceof ApiError && err.status === 403
            ? t('autorag.toast_delete_denied')
            : t('autorag.toast_delete_failed'),
          'error',
        );
      } finally {
        setBusy(false);
      }
    },
    [busy, scope, csrfToken, toast, resourceScope, rows],
  );

  const replayDlq = React.useCallback(
    async (id: string) => {
      const policy = rows?.find((row) => row.policy.policy_id === id)?.policy;
      if (busy || !policy) return;
      setBusy(true);
      try {
        const res =
          scope === 'admin'
            ? await replayAdminAutoRagDlq(id, csrfToken)
            : await replayUserAutoRagDlq(id, csrfToken);
        toast(t('autorag.toast_replayed', { n: res.recovered, id }), 'success');
        await resourceScope.invalidate(affectedPolicyKeys(scope, policy.source_bucket));
      } catch (err) {
        toast(
          err instanceof ApiError
            ? t('autorag.toast_replay_failed_status', { status: err.status })
            : t('autorag.toast_replay_failed'),
          'error',
        );
      } finally {
        setBusy(false);
      }
    },
    [busy, scope, csrfToken, toast, resourceScope, rows],
  );

  return {
    policies,
    busy,
    savePolicy,
    deletePolicy,
    replayDlq,
  };
}
