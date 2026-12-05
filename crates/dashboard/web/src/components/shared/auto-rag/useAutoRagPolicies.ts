import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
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
import type { AutoRagStatusReply, CreateAutoRagPolicyRequest } from '@/lib/types';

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
  const [items, setItems] = React.useState<AutoRagStatusReply[]>([]);
  const [busy, setBusy] = React.useState(false);
  const policiesReq = useLatestRequest();

  const loadPolicies = React.useCallback(async () => {
    await policiesReq.run(
      async () => {
        const bucketArg = defaultBucket ?? undefined;
        return scope === 'admin'
          ? await Promise.resolve(listAdminAutoRag(bucketArg))
          : await Promise.resolve(listUserAutoRag(bucketArg));
      },
      (list) => setItems(Array.isArray(list) ? list : []),
      () => setItems([]),
    );
  }, [policiesReq, scope, defaultBucket]);

  React.useEffect(() => {
    void loadPolicies();
  }, [loadPolicies, refreshSignal]);

  const savePolicy = React.useCallback(
    async (payload: CreateAutoRagPolicyRequest): Promise<boolean> => {
      if (busy) return false;
      setBusy(true);
      try {
        if (scope === 'admin') {
          await upsertAdminAutoRag(payload, csrfToken);
        } else {
          await upsertUserAutoRag(payload, csrfToken);
        }
        toast(t('autorag.toast_saved', { id: payload.policy_id }), 'success');
        await loadPolicies();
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
    [busy, scope, csrfToken, toast, loadPolicies],
  );

  const deletePolicy = React.useCallback(
    async (id: string) => {
      if (busy) return;
      setBusy(true);
      try {
        if (scope === 'admin') {
          await deleteAdminAutoRag(id, csrfToken);
        } else {
          await deleteUserAutoRag(id, csrfToken);
        }
        toast(t('autorag.toast_deleted', { id }), 'success');
        await loadPolicies();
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
    [busy, scope, csrfToken, toast, loadPolicies],
  );

  const replayDlq = React.useCallback(
    async (id: string) => {
      if (busy) return;
      setBusy(true);
      try {
        const res =
          scope === 'admin'
            ? await replayAdminAutoRagDlq(id, csrfToken)
            : await replayUserAutoRagDlq(id, csrfToken);
        toast(t('autorag.toast_replayed', { n: res.recovered, id }), 'success');
        await loadPolicies();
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
    [busy, scope, csrfToken, toast, loadPolicies],
  );

  return {
    items,
    busy,
    savePolicy,
    deletePolicy,
    replayDlq,
  };
}
