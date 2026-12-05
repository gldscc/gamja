import * as React from 'react';
import { parseAsOfMs } from '@/components/shared/BranchTimeTravelBar';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  createAdminBranch,
  deleteAdminBranch,
  diffAdminBranches,
  listAdminBranches,
  mergeAdminBranch,
} from '@/lib/api';
import type {
  BranchDiffEntry,
  BranchRef,
  BranchScopeKind,
  MergeStrategy,
} from '@/lib/types';

export interface CreateBranchInput {
  branchId: string;
  parentBranch: string;
  scopeKind: BranchScopeKind;
  scopeTarget: string;
  asOfRaw: string;
}

export function useAdminBranches(csrfToken: string, refreshSignal = 0) {
  const { toast } = useToast();
  const [branches, setBranches] = React.useState<BranchRef[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [diffEntries, setDiffEntries] = React.useState<BranchDiffEntry[]>([]);
  const [diffLoading, setDiffLoading] = React.useState(false);
  const branchesReq = useLatestRequest();
  const diffReq = useLatestRequest();

  const loadBranches = React.useCallback(async () => {
    await branchesReq.run(
      () => listAdminBranches(),
      (list) => setBranches(list),
      () => setBranches([]),
    );
  }, [branchesReq]);

  React.useEffect(() => {
    void loadBranches();
  }, [loadBranches, refreshSignal]);

  const createBranch = React.useCallback(
    async (input: CreateBranchInput): Promise<boolean> => {
      if (!input.branchId.trim() || !input.scopeTarget.trim() || busy) return false;
      setBusy(true);
      try {
        const asOfMs = parseAsOfMs(input.asOfRaw);
        await createAdminBranch(
          {
            branch_id: input.branchId.trim(),
            ...(input.parentBranch !== 'main' ? { parent_branch: input.parentBranch } : {}),
            scope: { kind: input.scopeKind, target: input.scopeTarget.trim() },
            ...(asOfMs !== null ? { as_of: { kind: 'timestamp_ms', value: asOfMs } } : {}),
          },
          csrfToken,
        );
        toast(`Created branch ${input.branchId.trim()}`, 'success');
        await loadBranches();
        return true;
      } catch (err) {
        toast(
          err instanceof ApiError ? `Branch create failed (${err.status})` : 'Branch create failed',
          'error',
        );
        return false;
      } finally {
        setBusy(false);
      }
    },
    [busy, csrfToken, loadBranches, toast],
  );

  const runDiff = React.useCallback(
    async (source: string, target: string) => {
      setDiffLoading(true);
      await diffReq.run(
        () => diffAdminBranches({ source_branch: source, target_branch: target }, csrfToken),
        (res) => setDiffEntries(res.entries ?? []),
        (err) => {
          toast(err instanceof ApiError ? `Diff failed (${err.status})` : 'Diff failed', 'error');
          setDiffEntries([]);
        },
        () => setDiffLoading(false),
      );
    },
    [csrfToken, diffReq, toast],
  );

  const mergeBranch = React.useCallback(
    async (sourceBranch: string, targetBranch: string, strategy: MergeStrategy): Promise<boolean> => {
      if (busy) return false;
      setBusy(true);
      try {
        const report = await mergeAdminBranch(
          {
            source_branch: sourceBranch,
            target_branch: targetBranch || 'main',
            strategy,
          },
          csrfToken,
        );
        toast(`Merged ${report.source_branch} into ${report.target_branch}`, 'success');
        await loadBranches();
        return true;
      } catch (err) {
        toast(err instanceof ApiError ? `Merge failed (${err.status})` : 'Merge failed', 'error');
        return false;
      } finally {
        setBusy(false);
      }
    },
    [busy, csrfToken, loadBranches, toast],
  );

  const deleteBranch = React.useCallback(
    async (branchId: string): Promise<boolean> => {
      if (busy) return false;
      setBusy(true);
      try {
        await deleteAdminBranch(branchId, csrfToken);
        toast(`Deleted branch ${branchId}`, 'success');
        await loadBranches();
        return true;
      } catch (err) {
        toast(err instanceof ApiError ? `Delete failed (${err.status})` : 'Delete failed', 'error');
        return false;
      } finally {
        setBusy(false);
      }
    },
    [busy, csrfToken, loadBranches, toast],
  );

  return {
    branches,
    busy,
    diffEntries,
    diffLoading,
    createBranch,
    runDiff,
    mergeBranch,
    deleteBranch,
  };
}
