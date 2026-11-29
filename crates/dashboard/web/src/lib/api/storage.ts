import type {
  AsOfPoint,
  BranchDiffResponse,
  BranchRef,
  BranchScope,
  BucketQuotaIlmSummary,
  CopyObjectRequest,
  CreateBranchRequest,
  CreateProjectionRequest,
  DiffBranchRequest,
  FileListResponse,
  HookConfig,
  HookDlqEntry,
  HookUpsertRequest,
  MergeBranchRequest,
  MergeReport,
  PresignObjectRequest,
  PresignObjectResponse,
  ProjectionRef,
  RegistryQueryResponse,
  SharesResponse,
  UploadStatusResponse,
  UserCatalogResponse,
  UserUsageResponse,
  UserVolumesResponse,
  VolumeSnapshot,
  VolumeSnapshotsResponse,
} from '../types';
import { ApiError, jsonPost, request, type RequestOptions } from './client';

// User Space: Catalog, Buckets, Files, Registry, Containers, Resumable Uploads
export const getCatalog = (
  {
    bucket,
    prefix = '',
    after = null,
    limit = 20,
    folders = true,
  }: {
    bucket?: string;
    prefix?: string;
    after?: string | null;
    limit?: number;
    folders?: boolean;
  } = {},
  options: RequestOptions = {},
) => {
  const { csrf, ...requestOptions } = options;
  if (!bucket) return request<UserCatalogResponse>('/console/api/user/catalog', requestOptions);
  return request<UserCatalogResponse>('/console/api/user/catalog', {
    ...requestOptions,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf || '' },
    body: JSON.stringify({ bucket, prefix, after, limit, folders }),
  });
};

export const getShares = (options?: RequestOptions) =>
  request<SharesResponse>('/console/api/user/files/shares', options);

export const getUserUsage = (options?: RequestOptions) =>
  request<UserUsageResponse>('/console/api/user/usage', options);

export const listFiles = (
  query: { share: string; path?: string; after?: string | null; limit?: number },
  options: RequestOptions = {},
) => {
  const { csrf, ...rest } = options;
  return request<FileListResponse>('/console/api/user/files/list', {
    ...rest,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf || '' },
    body: JSON.stringify({ limit: 20, ...query }),
  });
};

export const mkdir = (
  share: string,
  path: string,
  csrf: string,
  kind: 'files' | 'objects' = 'files',
  options?: RequestOptions,
) => jsonPost<unknown>(`/console/api/user/${kind}/mkdir`, { share, path }, csrf, options);

export function uploadFile(
  share: string,
  path: string,
  file: File,
  csrf: string,
  {
    kind = 'files',
    expectedVersion = null,
    signal,
    onProgress,
  }: {
    kind?: 'files' | 'objects';
    expectedVersion?: string | null;
    signal?: AbortSignal;
    onProgress?: (ratio: number) => void;
  } = {},
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const abort = () => xhr.abort();
    xhr.open('POST', `/console/api/user/${kind}/upload?${new URLSearchParams({ share, path })}`);
    xhr.withCredentials = true;
    xhr.timeout = 600_000;
    xhr.setRequestHeader('X-CSRF-Token', csrf);
    if (expectedVersion) xhr.setRequestHeader('If-Match', `"${expectedVersion}"`);
    xhr.setRequestHeader('Content-Type', file.type || 'application/octet-stream');
    xhr.responseType = 'json';
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0) onProgress?.(e.loaded / e.total);
    };
    xhr.onload = () => {
      signal?.removeEventListener('abort', abort);
      if (xhr.status >= 200 && xhr.status < 300) resolve(xhr.response);
      else reject(new ApiError(xhr.status));
    };
    xhr.onerror = xhr.ontimeout = () => {
      signal?.removeEventListener('abort', abort);
      reject(new ApiError(0));
    };
    xhr.onabort = () => {
      signal?.removeEventListener('abort', abort);
      reject(new DOMException('Upload canceled', 'AbortError'));
    };
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) {
      signal.removeEventListener('abort', abort);
      reject(new DOMException('Upload canceled', 'AbortError'));
      return;
    }
    xhr.send(file);
  });
}

export const storageCommand = (
  command: Record<string, unknown>,
  csrf: string,
  kind: 'files' | 'objects' = 'files',
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(`/console/api/user/${kind}/command`, command, csrf, {
    ...options,
    timeoutMs: 600_000,
  });

export const getRegistry = (
  {
    repository = null,
    reference = null,
    manifests = false,
    prefix = '',
    after = null,
  }: {
    repository?: string | null;
    reference?: string | null;
    manifests?: boolean;
    prefix?: string;
    after?: string | null;
  } = {},
  options: RequestOptions = {},
) => {
  const { csrf, ...rest } = options;
  return request<RegistryQueryResponse>('/console/api/user/registry/query', {
    ...rest,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf || '' },
    body: JSON.stringify({ repository, reference, manifests, prefix, after }),
  });
};

export const registryCommand = (
  command: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) => jsonPost<unknown>('/console/api/user/registry/command', command, csrf, options);

export const containerCommand = (
  command: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) => jsonPost<unknown>('/console/api/user/containers', command, csrf, options);

export interface UploadContext {
  csrf: string;
  kind: 'objects' | 'files';
  share: string;
  path: string;
}

export function uploadCommand<T = UploadStatusResponse>(
  ctx: UploadContext,
  operation: string,
  extra: Record<string, unknown> = {},
  options: RequestOptions = {},
): Promise<T> {
  return jsonPost<T>(
    '/console/api/user/uploads/command',
    {
      operation,
      kind: ctx.kind === 'objects' ? 'bucket' : 'share',
      share: ctx.share,
      path: ctx.path,
      ...extra,
    },
    ctx.csrf,
    {
      ...options,
      timeoutMs: operation === 'complete' ? 600_000 : 12_000,
    },
  );
}

export function sendUploadPart(
  ctx: UploadContext,
  id: string,
  partNumber: number,
  blob: Blob,
  checksumBase64: string,
  { signal, onProgress }: { signal?: AbortSignal; onProgress?: (loaded: number) => void } = {},
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const abort = () => xhr.abort();
    xhr.open(
      'POST',
      '/console/api/user/uploads/part?' +
        new URLSearchParams({
          kind: ctx.kind === 'objects' ? 'bucket' : 'share',
          share: ctx.share,
          path: ctx.path,
          id,
          number: String(partNumber),
        }),
    );
    xhr.withCredentials = true;
    xhr.timeout = 600_000;
    xhr.responseType = 'json';
    xhr.setRequestHeader('X-CSRF-Token', ctx.csrf);
    xhr.setRequestHeader('X-Content-SHA256', checksumBase64);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress?.(e.loaded);
    };
    const finish = () => signal?.removeEventListener('abort', abort);
    xhr.onload = () => {
      finish();
      if (xhr.status >= 200 && xhr.status < 300) resolve(xhr.response);
      else reject(new ApiError(xhr.status));
    };
    xhr.onerror = xhr.ontimeout = () => {
      finish();
      reject(new ApiError(xhr.status || 503));
    };
    xhr.onabort = () => {
      finish();
      reject(new DOMException('Upload paused', 'AbortError'));
    };
    if (signal?.aborted) {
      reject(new DOMException('Upload paused', 'AbortError'));
      return;
    }
    signal?.addEventListener('abort', abort, { once: true });
    xhr.send(blob);
  });
}

// Wave 2.5 User Space Developer APIs
export async function copyUserObject(
  req: CopyObjectRequest,
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> {
  try {
    return await jsonPost<unknown>('/console/api/user/objects/copy', req, csrf, options);
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
      return storageCommand(
        {
          operation: 'copy',
          share: req.source_bucket,
          path: req.source_key,
          version: req.version ?? '',
          target_share: req.dest_bucket,
          target: req.dest_key,
        },
        csrf,
        'objects',
        options,
      );
    }
    throw err;
  }
}

export const presignUserObject = (
  req: PresignObjectRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<PresignObjectResponse>('/console/api/user/objects/presign', req, csrf, options);

export const getBucketQuotaIlmSummary = (bucket: string, options?: RequestOptions) =>
  request<BucketQuotaIlmSummary>(
    `/console/api/user/objects/summary?${new URLSearchParams({ bucket })}`,
    options,
  );

export async function renameUserFile(
  req: { share: string; path: string; target: string; version?: string },
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> {
  try {
    return await jsonPost<unknown>('/console/api/user/files/rename', req, csrf, options);
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
      return storageCommand(
        {
          operation: 'move',
          share: req.share,
          path: req.path,
          version: req.version ?? '',
          target: req.target,
        },
        csrf,
        'files',
        options,
      );
    }
    throw err;
  }
}

export async function createUserRepository(
  repository: string,
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> {
  try {
    return await jsonPost<unknown>(
      '/console/api/user/registry/repositories',
      { repository },
      csrf,
      options,
    );
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
      return registryCommand({ operation: 'create', repository }, csrf, options);
    }
    throw err;
  }
}

// User Block Volumes & COW Snapshots
export const getUserVolumes = (options?: RequestOptions) =>
  request<UserVolumesResponse>('/console/api/user/volumes', options);

export const getUserVolumeSnapshots = (volumeId: string, options?: RequestOptions) =>
  request<VolumeSnapshotsResponse>(
    `/console/api/user/volumes/${encodeURIComponent(volumeId)}/snapshots`,
    options,
  );

export const createUserVolumeSnapshot = (
  volumeId: string,
  name: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<VolumeSnapshot>(
    `/console/api/user/volumes/${encodeURIComponent(volumeId)}/snapshots`,
    { name },
    csrf,
    options,
  );

export const restoreUserVolumeSnapshot = (
  volumeId: string,
  snapId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<unknown>(
    `/console/api/user/volumes/${encodeURIComponent(volumeId)}/snapshots/${encodeURIComponent(snapId)}/restore`,
    {},
    csrf,
    options,
  );

// User Webhooks & CDC
export const getUserWebhooks = (options?: RequestOptions) =>
  request<{ hooks: HookConfig[] }>('/console/api/user/webhooks', options);

export const upsertUserWebhook = (
  hook: HookUpsertRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<HookConfig>('/console/api/user/webhooks', hook, csrf, options);

export const testUserWebhook = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<{ ok: boolean }>('/console/api/user/webhooks/test', { hook_id: id }, csrf, options);

export const deleteUserWebhook = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(
    `/console/api/user/webhooks/${encodeURIComponent(id)}/delete`,
    {},
    csrf,
    options,
  );

export const getUserWebhookDlq = (options?: RequestOptions) =>
  request<{ entries: HookDlqEntry[] }>('/console/api/user/webhooks/dlq', options);

export const replayUserWebhookDlq = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(
    `/console/api/user/webhooks/dlq/${encodeURIComponent(id)}/replay`,
    {},
    csrf,
    options,
  );

function branchQueryString(scope?: BranchScope): string {
  if (!scope) return '';
  const qs = new URLSearchParams({ kind: scope.kind, target: scope.target });
  return `?${qs.toString()}`;
}

// COW Branches & Time-Travel (Admin + User Space)
export const listAdminBranches = async (
  scope?: BranchScope,
  options?: RequestOptions,
): Promise<BranchRef[]> => {
  const res = await request<{ branches: BranchRef[] }>(
    `/console/api/admin/branches${branchQueryString(scope)}`,
    options,
  );
  return Array.isArray(res?.branches) ? res.branches : [];
};

export const createAdminBranch = (
  payload: CreateBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<BranchRef>('/console/api/admin/branches', payload, csrf, options);

export const diffAdminBranches = (
  payload: DiffBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<BranchDiffResponse>('/console/api/admin/branches/diff', payload, csrf, options);

export const mergeAdminBranch = (
  payload: MergeBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<MergeReport>('/console/api/admin/branches/merge', payload, csrf, options);

export const deleteAdminBranch = (branchId: string, csrf: string, options?: RequestOptions) =>
  jsonPost<{ deleted: boolean; branch_id: string }>(
    '/console/api/admin/branches/delete',
    { branch_id: branchId },
    csrf,
    options,
  );

export const resolveAdminAsOf = (asOf: AsOfPoint, csrf: string, options?: RequestOptions) =>
  jsonPost<{ generation: number }>(
    '/console/api/admin/branches/resolve-as-of',
    { as_of: asOf },
    csrf,
    options,
  );

export const listUserBranches = async (
  scope?: BranchScope,
  options?: RequestOptions,
): Promise<BranchRef[]> => {
  const res = await request<{ branches: BranchRef[] }>(
    `/console/api/user/branches${branchQueryString(scope)}`,
    options,
  );
  return Array.isArray(res?.branches) ? res.branches : [];
};

export const createUserBranch = (
  payload: CreateBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<BranchRef>('/console/api/user/branches', payload, csrf, options);

export const diffUserBranches = (
  payload: DiffBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<BranchDiffResponse>('/console/api/user/branches/diff', payload, csrf, options);

export const mergeUserBranch = (
  payload: MergeBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<MergeReport>('/console/api/user/branches/merge', payload, csrf, options);

export const deleteUserBranch = (branchId: string, csrf: string, options?: RequestOptions) =>
  jsonPost<{ deleted: boolean; branch_id: string }>(
    '/console/api/user/branches/delete',
    { branch_id: branchId },
    csrf,
    options,
  );

export const resolveUserAsOf = (asOf: AsOfPoint, csrf: string, options?: RequestOptions) =>
  jsonPost<{ generation: number }>(
    '/console/api/user/branches/resolve-as-of',
    { as_of: asOf },
    csrf,
    options,
  );

function projectionQueryString(sourceKind?: 's3_bucket' | 'oci_repository_tag'): string {
  if (!sourceKind) return '';
  return `?${new URLSearchParams({ source_kind: sourceKind }).toString()}`;
}

// Unified View Projections (Admin + User Space)
export const listAdminProjections = async (
  sourceKind?: 's3_bucket' | 'oci_repository_tag',
  options?: RequestOptions,
): Promise<ProjectionRef[]> => {
  const res = await request<{ projections: ProjectionRef[] }>(
    `/console/api/admin/projections${projectionQueryString(sourceKind)}`,
    options,
  );
  return Array.isArray(res?.projections) ? res.projections : [];
};

export const createAdminProjection = (
  payload: CreateProjectionRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<ProjectionRef>('/console/api/admin/projections/create', payload, csrf, options);

export const deleteAdminProjection = (
  projectionId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<{ deleted: boolean; projection_id: string }>(
    `/console/api/admin/projections/${encodeURIComponent(projectionId)}/delete`,
    {},
    csrf,
    options,
  );

export const listUserProjections = async (
  sourceKind?: 's3_bucket' | 'oci_repository_tag',
  options?: RequestOptions,
): Promise<ProjectionRef[]> => {
  const res = await request<{ projections: ProjectionRef[] }>(
    `/console/api/user/projections${projectionQueryString(sourceKind)}`,
    options,
  );
  return Array.isArray(res?.projections) ? res.projections : [];
};

export const createUserProjection = (
  payload: CreateProjectionRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<ProjectionRef>('/console/api/user/projections/create', payload, csrf, options);

export const deleteUserProjection = (
  projectionId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<{ deleted: boolean; projection_id: string }>(
    `/console/api/user/projections/${encodeURIComponent(projectionId)}/delete`,
    {},
    csrf,
    options,
  );
