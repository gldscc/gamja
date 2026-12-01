import type {
  AsOfPoint,
  BranchDiffResponse,
  BranchRef,
  BranchScope,
  CreateBranchRequest,
  DiffBranchRequest,
  MergeBranchRequest,
  MergeReport,
} from '../../types';
import { fetchJson, jsonPost, type RequestOptions } from '../client';

function branchQueryString(scope?: BranchScope): string {
  if (!scope) return '';
  const qs = new URLSearchParams({ kind: scope.kind, target: scope.target });
  return `?${qs.toString()}`;
}

function createBranchApi(scopePrefix: 'admin' | 'user') {
  const base = `/console/api/${scopePrefix}/branches`;
  return {
    list: async (scope?: BranchScope, options?: RequestOptions): Promise<BranchRef[]> => {
      const res = await fetchJson<{ branches: BranchRef[] }>(
        `${base}${branchQueryString(scope)}`,
        options,
      );
      return Array.isArray(res?.branches) ? res.branches : [];
    },
    create: (payload: CreateBranchRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<BranchRef>(base, payload, csrf, options),
    diff: (payload: DiffBranchRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<BranchDiffResponse>(`${base}/diff`, payload, csrf, options),
    merge: (payload: MergeBranchRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<MergeReport>(`${base}/merge`, payload, csrf, options),
    remove: (branchId: string, csrf: string, options?: RequestOptions) =>
      jsonPost<{ deleted: boolean; branch_id: string }>(
        `${base}/delete`,
        { branch_id: branchId },
        csrf,
        options,
      ),
    resolveAsOf: (asOf: AsOfPoint, csrf: string, options?: RequestOptions) =>
      jsonPost<{ generation: number }>(`${base}/resolve-as-of`, { as_of: asOf }, csrf, options),
  };
}

const adminBranches = createBranchApi('admin');
const userBranches = createBranchApi('user');

export const listAdminBranches = adminBranches.list;
export const createAdminBranch = adminBranches.create;
export const diffAdminBranches = adminBranches.diff;
export const mergeAdminBranch = adminBranches.merge;
export const deleteAdminBranch = adminBranches.remove;
export const resolveAdminAsOf = adminBranches.resolveAsOf;

export const listUserBranches = userBranches.list;
export const createUserBranch = userBranches.create;
export const diffUserBranches = userBranches.diff;
export const mergeUserBranch = userBranches.merge;
export const deleteUserBranch = userBranches.remove;
export const resolveUserAsOf = userBranches.resolveAsOf;
