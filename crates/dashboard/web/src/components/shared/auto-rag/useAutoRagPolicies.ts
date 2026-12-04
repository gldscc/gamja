import * as React from 'react';
import { useToast } from '@/components/shared/ToastProvider';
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
        toast(`Saved Auto-RAG policy ${payload.policy_id}`, 'success');
        await loadPolicies();
        return true;
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) {
          toast('Access denied for bucket or target table.', 'error');
        } else {
          toast(
            err instanceof ApiError
              ? `Auto-RAG policy save failed (${err.status})`
              : 'Auto-RAG policy save failed',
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
        toast(`Deleted Auto-RAG policy ${id}`, 'success');
        await loadPolicies();
      } catch (err) {
        toast(
          err instanceof ApiError && err.status === 403
            ? 'Access denied for Auto-RAG policy delete.'
            : 'Failed to delete Auto-RAG policy.',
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
        toast(`Replayed ${res.recovered} DLQ item(s) for ${id}`, 'success');
        await loadPolicies();
      } catch (err) {
        toast(
          err instanceof ApiError ? `DLQ replay failed (${err.status})` : 'DLQ replay failed',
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
