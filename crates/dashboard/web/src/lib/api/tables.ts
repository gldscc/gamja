import type {
  AutoRagReplayResponse,
  AutoRagStatusReply,
  CreateAutoRagPolicyRequest,
  CreateUserTableRequest,
  HybridSearchRequest,
  HybridSearchResponse,
  MultiVecSearchRequest,
  MultiVecSearchResponse,
  TableItemsQueryRequest,
  TableItemsResponse,
  UserTablesResponse,
} from '../types';
import { ApiError, jsonPost, request, type RequestOptions } from './client';

// Tables, Vector & Hybrid Search
export const hybridSearchTable = (
  tableName: string,
  payload: HybridSearchRequest,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<HybridSearchResponse>(
    `/console/api/tables/${encodeURIComponent(tableName)}/hybrid-search`,
    payload,
    csrf,
    options,
  );

export const multiVecSearchTable = (
  tableName: string,
  payload: MultiVecSearchRequest,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<MultiVecSearchResponse>(
    `/console/api/tables/${encodeURIComponent(tableName)}/multivec-search`,
    payload,
    csrf,
    options,
  );

// User Tables & Vector
export const getUserTables = (options?: RequestOptions) =>
  request<UserTablesResponse>('/console/api/user/tables', options);

export const createUserTable = (
  req: CreateUserTableRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<unknown>('/console/api/user/tables', req, csrf, options);

export const deleteUserTable = (name: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(`/console/api/user/tables/${encodeURIComponent(name)}/delete`, {}, csrf, options);

export const queryUserTableItems = (
  table: string,
  params: TableItemsQueryRequest,
  csrf: string,
  options: RequestOptions = {},
) =>
  jsonPost<TableItemsResponse>(
    `/console/api/user/tables/${encodeURIComponent(table)}/items/query`,
    {
      ...params,
      ...(options.branchName && options.branchName !== 'main'
        ? { branch_name: options.branchName }
        : {}),
      ...(typeof options.asOfMs === 'number' && options.asOfMs > 0
        ? { as_of_ms: Math.floor(options.asOfMs) }
        : {}),
    },
    csrf,
    options,
  );

export const putUserTableItem = (
  table: string,
  item: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(
    `/console/api/user/tables/${encodeURIComponent(table)}/items/put`,
    {
      item,
      ...(options.branchName && options.branchName !== 'main'
        ? { branch_name: options.branchName }
        : {}),
      ...(typeof options.asOfMs === 'number' && options.asOfMs > 0
        ? { as_of_ms: Math.floor(options.asOfMs) }
        : {}),
    },
    csrf,
    options,
  );

export const updateUserTableItem = (
  table: string,
  key: Record<string, unknown>,
  updates: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(
    `/console/api/user/tables/${encodeURIComponent(table)}/items/update`,
    {
      key,
      updates,
      ...(options.branchName && options.branchName !== 'main'
        ? { branch_name: options.branchName }
        : {}),
      ...(typeof options.asOfMs === 'number' && options.asOfMs > 0
        ? { as_of_ms: Math.floor(options.asOfMs) }
        : {}),
    },
    csrf,
    options,
  );

export const deleteUserTableItem = (
  table: string,
  key: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(
    `/console/api/user/tables/${encodeURIComponent(table)}/items/delete`,
    {
      key,
      ...(options.branchName && options.branchName !== 'main'
        ? { branch_name: options.branchName }
        : {}),
      ...(typeof options.asOfMs === 'number' && options.asOfMs > 0
        ? { as_of_ms: Math.floor(options.asOfMs) }
        : {}),
    },
    csrf,
    options,
  );

export async function userHybridSearchTable(
  tableName: string,
  payload: HybridSearchRequest,
  csrf: string,
  options: RequestOptions = {},
): Promise<HybridSearchResponse> {
  try {
    return await jsonPost<HybridSearchResponse>(
      `/console/api/user/tables/${encodeURIComponent(tableName)}/hybrid-search`,
      payload,
      csrf,
      options,
    );
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
      return hybridSearchTable(tableName, payload, csrf, options);
    }
    throw err;
  }
}

export async function userMultiVecSearchTable(
  tableName: string,
  payload: MultiVecSearchRequest,
  csrf: string,
  options: RequestOptions = {},
): Promise<MultiVecSearchResponse> {
  try {
    return await jsonPost<MultiVecSearchResponse>(
      `/console/api/user/tables/${encodeURIComponent(tableName)}/multivec-search`,
      payload,
      csrf,
      options,
    );
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
      return multiVecSearchTable(tableName, payload, csrf, options);
    }
    throw err;
  }
}

function autoRagQueryString(bucket?: string): string {
  if (!bucket) return '';
  return `?${new URLSearchParams({ bucket }).toString()}`;
}

// Storage-Native Auto-RAG Policies & DLQ (Admin + User Space)
export const listAdminAutoRag = async (
  bucket?: string,
  options?: RequestOptions,
): Promise<AutoRagStatusReply[]> => {
  const res = await request<{ policies: AutoRagStatusReply[] }>(
    `/console/api/admin/autorag${autoRagQueryString(bucket)}`,
    options,
  );
  return Array.isArray(res?.policies) ? res.policies : [];
};

export const upsertAdminAutoRag = (
  payload: CreateAutoRagPolicyRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<AutoRagStatusReply>('/console/api/admin/autorag/create', payload, csrf, options);

export const deleteAdminAutoRag = (
  policyId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<{ deleted: boolean; policy_id: string }>(
    `/console/api/admin/autorag/${encodeURIComponent(policyId)}/delete`,
    {},
    csrf,
    options,
  );

export const replayAdminAutoRagDlq = (
  policyId: string,
  csrf: string,
  entryId?: string,
  options?: RequestOptions,
) =>
  jsonPost<AutoRagReplayResponse>(
    `/console/api/admin/autorag/${encodeURIComponent(policyId)}/dlq/replay`,
    entryId ? { entry_id: entryId } : {},
    csrf,
    options,
  );

export const listUserAutoRag = async (
  bucket?: string,
  options?: RequestOptions,
): Promise<AutoRagStatusReply[]> => {
  const res = await request<{ policies: AutoRagStatusReply[] }>(
    `/console/api/user/autorag${autoRagQueryString(bucket)}`,
    options,
  );
  return Array.isArray(res?.policies) ? res.policies : [];
};

export const upsertUserAutoRag = (
  payload: CreateAutoRagPolicyRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<AutoRagStatusReply>('/console/api/user/autorag/create', payload, csrf, options);

export const deleteUserAutoRag = (
  policyId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<{ deleted: boolean; policy_id: string }>(
    `/console/api/user/autorag/${encodeURIComponent(policyId)}/delete`,
    {},
    csrf,
    options,
  );

export const replayUserAutoRagDlq = (
  policyId: string,
  csrf: string,
  entryId?: string,
  options?: RequestOptions,
) =>
  jsonPost<AutoRagReplayResponse>(
    `/console/api/user/autorag/${encodeURIComponent(policyId)}/dlq/replay`,
    entryId ? { entry_id: entryId } : {},
    csrf,
    options,
  );
