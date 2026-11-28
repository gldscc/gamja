import type {
  AdminOpExecuteReply,
  AdminOpPreviewReply,
  AuditLogReply,
  AuthStatus,
  AutopilotAskResponse,
  AutopilotContext,
  AutopilotDecideRequest,
  AutopilotDecideResponse,
  AutopilotPrescriptionsResponse,
  AutopilotStatus,
  AutopilotTicketPayload,
  AutoRagReplayResponse,
  AutoRagStatusReply,
  AsOfPoint,
  BranchDiffResponse,
  BranchRef,
  BranchScope,
  BucketQuotaIlmSummary,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ConsoleAdminOp,
  CopyObjectRequest,
  CreateAutoRagPolicyRequest,
  CreateBranchRequest,
  CreateProjectionRequest,
  CreateUserTableRequest,
  DavCredentialsResponse,
  DecisionAiModeResponse,
  DiffBranchRequest,
  DoctorReport,
  ErasureStatus,
  ExternalAuthConfig,
  ExternalAuthUpsertReq,
  FileListResponse,
  HookConfig,
  HookDlqEntry,
  HookUpsertRequest,
  HybridSearchRequest,
  HybridSearchResponse,
  IssuedScimToken,
  ManagementCommand,
  MergeBranchRequest,
  MergeReport,
  MultiVecSearchRequest,
  MultiVecSearchResponse,
  OidcDiscoveryTestResp,
  OutboxEventRecord,
  PreflightReport,
  PresignObjectRequest,
  PresignObjectResponse,
  ProjectionRef,
  RbacPolicy,
  RbacSettings,
  RegistryQueryResponse,
  RollupWindow,
  ScimDirectory,
  ScimRotateTokenResp,
  Session,
  SharesResponse,
  Snapshot,
  StsCredentialsRequest,
  StsCredentialsResponse,
  TableItemsQueryRequest,
  TableItemsResponse,
  Tier2ApprovalMode,
  UploadStatusResponse,
  UserCatalogResponse,
  UserEndpointsResponse,
  UserTablesResponse,
  UserUsageResponse,
  UserVolumesResponse,
  ViewerRange,
  VolumeSnapshot,
  VolumeSnapshotsResponse,
} from './types';

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message?: string) {
    super(message || `Request failed (${status})`);
    this.name = 'ApiError';
    this.status = status;
  }
}

export interface RequestOptions extends Omit<RequestInit, 'headers'> {
  timeoutMs?: number;
  responseType?: 'json' | 'text';
  headers?: Record<string, string>;
  csrf?: string;
  branchName?: string | null;
  asOfMs?: number | null;
}

export async function request<T = unknown>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const {
    timeoutMs = 12_000,
    responseType = 'json',
    csrf: _csrf,
    branchName,
    asOfMs,
    headers: rawHeaders,
    ...fetchOptions
  } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const abort = () => controller.abort();
  options.signal?.addEventListener('abort', abort, { once: true });
  if (options.signal?.aborted) controller.abort();

  const bHeaders = buildBranchHeaders(branchName, asOfMs);
  const mergedHeaders =
    rawHeaders || Object.keys(bHeaders).length > 0
      ? { ...(rawHeaders || {}), ...bHeaders }
      : undefined;

  try {
    const response = await fetch(path, {
      ...fetchOptions,
      ...(mergedHeaders ? { headers: mergedHeaders } : {}),
      credentials: 'same-origin',
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status === 204) return null as T;
    if (responseType === 'text') return (await response.text()) as T;
    return (await response.json()) as T;
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', abort);
  }
}

function jsonRequest<T>(
  method: 'POST' | 'PUT',
  path: string,
  body: unknown,
  csrf: string,
  options: RequestOptions = {},
): Promise<T> {
  return request<T>(path, {
    ...options,
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrf,
      ...(options.headers || {}),
    },
    body: JSON.stringify(body),
  });
}

function jsonPost<T>(path: string, body: unknown, csrf: string, options: RequestOptions = {}): Promise<T> {
  return jsonRequest<T>('POST', path, body, csrf, options);
}

function jsonPut<T>(path: string, body: unknown, csrf: string, options: RequestOptions = {}): Promise<T> {
  return jsonRequest<T>('PUT', path, body, csrf, options);
}

// Session & Authentication
export const getSession = (options?: RequestOptions) => request<Session>('/auth/session', options);
export const getAuthStatus = (options?: RequestOptions) =>
  request<AuthStatus>('/auth/status', options);
export const getViewerRange = (options?: RequestOptions) =>
  request<ViewerRange>('/auth/range', options);

export const login = (password: string) =>
  request<Session>('/auth/local/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password }),
  });

export const logout = (csrf: string) =>
  request<null>('/auth/logout', {
    method: 'POST',
    headers: { 'X-CSRF-Token': csrf },
  });

export const createDavCredentials = (csrf: string) =>
  jsonPost<DavCredentialsResponse>('/auth/dav/credentials', {}, csrf);

// RBAC & SCIM Directory
export const getRbac = (options?: RequestOptions) => request<RbacPolicy>('/auth/rbac', options);
export const saveRbac = (settings: RbacSettings, csrf: string) =>
  jsonPost<{ ok: boolean; revision: string }>('/auth/rbac', settings, csrf);
export const simulateRbac = (payload: Record<string, unknown>, csrf: string) =>
  jsonPost<ViewerRange>('/auth/rbac/simulate', payload, csrf);

export const getDirectory = (options?: RequestOptions) =>
  request<ScimDirectory>('/auth/directory', options);
export const createScimToken = (name: string, csrf: string) =>
  jsonPost<IssuedScimToken>('/auth/scim/tokens', { name }, csrf);
export const revokeScimToken = (id: string, csrf: string) =>
  jsonPost<null>('/auth/scim/tokens/revoke', { id }, csrf);
export const setScimUserActive = (id: string, active: boolean, csrf: string) =>
  jsonPost<null>('/auth/scim/users/status', { id, active }, csrf);

// External Auth Admin API
export const getAdminExternalAuth = (options?: RequestOptions) =>
  request<ExternalAuthConfig>('/console/api/admin/auth/config', options);
export const saveAdminExternalAuth = (payload: ExternalAuthUpsertReq, csrf: string) =>
  jsonPut<ExternalAuthConfig>('/console/api/admin/auth/config', payload, csrf);
export const testAdminOidcDiscovery = (issuerUrl: string, csrf: string) =>
  jsonPost<OidcDiscoveryTestResp>(
    '/console/api/admin/auth/oidc/test',
    { issuer_url: issuerUrl.trim() },
    csrf,
  );
export const rotateAdminScimToken = (csrf: string) =>
  jsonPost<ScimRotateTokenResp>('/console/api/admin/auth/scim/rotate', {}, csrf);

// Snapshots, Audit & 4-Layer Guarded Admin Ops
export const getSnapshot = (options?: RequestOptions) =>
  request<Snapshot>('/console/api/snapshot', options);
export const getClusterSnapshot = (options?: RequestOptions) =>
  request<ClusterSnapshot>('/console/api/cluster/snapshot', options);

export const getAuditLog = (
  { after_seq = 0, limit = 64 }: { after_seq?: number; limit?: number } = {},
  options: RequestOptions = {},
) =>
  request<AuditLogReply>(
    `/console/api/admin/audit?${new URLSearchParams({
      after_seq: String(after_seq),
      limit: String(limit),
    })}`,
    options,
  );

export const previewAdminOp = (op: ConsoleAdminOp, csrf: string) =>
  jsonPost<AdminOpPreviewReply>('/console/api/admin/ops/preview', { op }, csrf);

export const executeAdminOp = (
  op: ConsoleAdminOp,
  confirmationToken: string,
  confirmTarget: string,
  csrf: string,
) =>
  jsonPost<AdminOpExecuteReply>(
    '/console/api/admin/ops',
    {
      op,
      confirmation_token: confirmationToken,
      confirm_target: confirmTarget,
    },
    csrf,
  );

export const operate = (command: ManagementCommand, confirmation: string, csrf: string) =>
  jsonPost<{ id: number; name: string; state: string; progress: number | null; detail: string }>(
    '/console/api/operations',
    { command, confirmation },
    csrf,
  );

export const previewPlacement = (file: BodyInit, csrf: string) =>
  request<string>('/console/api/placement/preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: file,
    responseType: 'text',
  });

// Ops Telemetry, Erasure, Doctor & Preflight
export const getErasureStatus = (options?: RequestOptions) =>
  request<ErasureStatus>('/console/api/ops/erasure', options);

export const getOpsTelemetry = (window: RollupWindow = '1m', options?: RequestOptions) =>
  request<ClusterTelemetrySummary>(
    `/console/api/ops/telemetry?${new URLSearchParams({ window })}`,
    options,
  );

export const getOpsDoctor = (options?: RequestOptions) =>
  request<DoctorReport>('/console/api/ops/doctor', options);

export const getOpsPreflight = (options?: RequestOptions) =>
  request<PreflightReport>('/console/api/ops/preflight', options);

// Outbox Events & Alert Hooks + DLQ
export const getOutboxEvents = (
  { since_seq = 0, limit = 50 }: { since_seq?: number; limit?: number } = {},
  options: RequestOptions = {},
) =>
  request<{ events: OutboxEventRecord[] }>(
    `/console/api/events/outbox?${new URLSearchParams({
      since_seq: String(since_seq),
      limit: String(limit),
    })}`,
    options,
  );

export function subscribeOutboxStream(
  sinceSeq: number,
  onEvent: (record: OutboxEventRecord) => void,
  onError?: () => void,
): EventSource | null {
  if (typeof EventSource === 'undefined') return null;
  const src = new EventSource(`/console/api/events/stream?since_seq=${sinceSeq}`);
  src.addEventListener('cloudevent', (ev) => {
    try {
      const rec = JSON.parse((ev as MessageEvent).data) as OutboxEventRecord;
      if (rec) onEvent(rec);
    } catch {
      // Ignore malformed frames.
    }
  });
  src.onerror = () => {
    onError?.();
  };
  return src;
}

export const getHooks = (options?: RequestOptions) =>
  request<{ hooks: HookConfig[] }>('/console/api/hooks', options);

export const upsertHook = (hook: HookUpsertRequest, csrf: string) =>
  jsonPost<HookConfig>('/console/api/hooks', hook, csrf);

export const deleteHook = (id: string, csrf: string) =>
  jsonPost<unknown>(`/console/api/hooks/${encodeURIComponent(id)}/delete`, {}, csrf);

export const testHook = (payload: { hook_id: string }, csrf: string) =>
  jsonPost<{ ok: boolean }>('/console/api/hooks/test', payload, csrf);

export const getHookDlq = (options?: RequestOptions) =>
  request<{ entries: HookDlqEntry[] }>('/console/api/hooks/dlq', options);

export const replayHookDlq = (id: string, csrf: string) =>
  jsonPost<unknown>(`/console/api/hooks/dlq/${encodeURIComponent(id)}/replay`, {}, csrf);

// Tables, Vector & Hybrid Search
export const hybridSearchTable = (
  tableName: string,
  payload: HybridSearchRequest,
  csrf: string,
) =>
  jsonPost<HybridSearchResponse>(
    `/console/api/tables/${encodeURIComponent(tableName)}/hybrid-search`,
    payload,
    csrf,
  );

export const multiVecSearchTable = (
  tableName: string,
  payload: MultiVecSearchRequest,
  csrf: string,
) =>
  jsonPost<MultiVecSearchResponse>(
    `/console/api/tables/${encodeURIComponent(tableName)}/multivec-search`,
    payload,
    csrf,
  );

// Decision AI (Autopilot Proxy)
export const getAutopilotStatus = (options?: RequestOptions) =>
  request<AutopilotStatus>('/console/api/autopilot/status', options);

export const setDecisionAiMode = (mode: Tier2ApprovalMode, csrf: string) =>
  jsonPost<DecisionAiModeResponse>('/console/api/autopilot/mode', { mode }, csrf);

export const getAutopilotPrescriptions = (options?: RequestOptions) =>
  request<AutopilotPrescriptionsResponse>('/console/api/autopilot/prescriptions', options);

export const runAutopilotDecide = (payload: AutopilotDecideRequest, csrf: string) =>
  jsonPost<AutopilotDecideResponse>('/console/api/autopilot/decide', payload, csrf, {
    timeoutMs: 30_000,
  });

export const askAutopilot = (
  question: string,
  csrf: string,
  context: AutopilotContext | string | null = null,
) => {
  const serializedContext =
    typeof context === 'string'
      ? context.trim() || null
      : context
        ? JSON.stringify(context)
        : null;
  return jsonPost<AutopilotAskResponse>(
    '/console/api/autopilot/ask',
    serializedContext ? { question, context: serializedContext } : { question },
    csrf,
    { timeoutMs: 60_000 },
  );
};

export const ingestAutopilotTicket = (payload: AutopilotTicketPayload, csrf: string) =>
  jsonPost<unknown>('/console/api/autopilot/tickets', payload, csrf);

export const approveAutopilotCard = (id: string, csrf: string) =>
  jsonPost<unknown>(`/console/api/autopilot/approvals/${encodeURIComponent(id)}/approve`, {}, csrf);

export const rejectAutopilotCard = (id: string, reason: string, csrf: string) =>
  jsonPost<unknown>(
    `/console/api/autopilot/approvals/${encodeURIComponent(id)}/reject`,
    { reason },
    csrf,
  );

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
) => jsonPost<unknown>(`/console/api/user/${kind}/mkdir`, { share, path }, csrf);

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

export async function copyUserObject(req: CopyObjectRequest, csrf: string): Promise<unknown> {
  try {
    return await jsonPost<unknown>('/console/api/user/objects/copy', req, csrf);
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
      );
    }
    throw err;
  }
}

export const presignUserObject = (req: PresignObjectRequest, csrf: string) =>
  jsonPost<PresignObjectResponse>('/console/api/user/objects/presign', req, csrf);

export const getBucketQuotaIlmSummary = (bucket: string, options?: RequestOptions) =>
  request<BucketQuotaIlmSummary>(
    `/console/api/user/objects/summary?${new URLSearchParams({ bucket })}`,
    options,
  );

export async function renameUserFile(
  req: { share: string; path: string; target: string; version?: string },
  csrf: string,
): Promise<unknown> {
  try {
    return await jsonPost<unknown>('/console/api/user/files/rename', req, csrf);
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
      );
    }
    throw err;
  }
}

export async function createUserRepository(repository: string, csrf: string): Promise<unknown> {
  try {
    return await jsonPost<unknown>('/console/api/user/registry/repositories', { repository }, csrf);
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
      return registryCommand({ operation: 'create', repository }, csrf);
    }
    throw err;
  }
}

// User Tables & Vector
export const getUserTables = (options?: RequestOptions) =>
  request<UserTablesResponse>('/console/api/user/tables', options);

export const createUserTable = (req: CreateUserTableRequest, csrf: string) =>
  jsonPost<unknown>('/console/api/user/tables', req, csrf);

export const deleteUserTable = (name: string, csrf: string) =>
  jsonPost<unknown>(`/console/api/user/tables/${encodeURIComponent(name)}/delete`, {}, csrf);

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
      return hybridSearchTable(tableName, payload, csrf);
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
      return multiVecSearchTable(tableName, payload, csrf);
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

export const createUserVolumeSnapshot = (volumeId: string, name: string, csrf: string) =>
  jsonPost<VolumeSnapshot>(
    `/console/api/user/volumes/${encodeURIComponent(volumeId)}/snapshots`,
    { name },
    csrf,
  );

export const restoreUserVolumeSnapshot = (volumeId: string, snapId: string, csrf: string) =>
  jsonPost<unknown>(
    `/console/api/user/volumes/${encodeURIComponent(volumeId)}/snapshots/${encodeURIComponent(snapId)}/restore`,
    {},
    csrf,
  );

// User Webhooks & CDC
export const getUserWebhooks = (options?: RequestOptions) =>
  request<{ hooks: HookConfig[] }>('/console/api/user/webhooks', options);

export const upsertUserWebhook = (hook: HookUpsertRequest, csrf: string) =>
  jsonPost<HookConfig>('/console/api/user/webhooks', hook, csrf);

export const testUserWebhook = (id: string, csrf: string) =>
  jsonPost<{ ok: boolean }>('/console/api/user/webhooks/test', { hook_id: id }, csrf);

export const deleteUserWebhook = (id: string, csrf: string) =>
  jsonPost<unknown>(`/console/api/user/webhooks/${encodeURIComponent(id)}/delete`, {}, csrf);

export const getUserWebhookDlq = (options?: RequestOptions) =>
  request<{ entries: HookDlqEntry[] }>('/console/api/user/webhooks/dlq', options);

export const replayUserWebhookDlq = (id: string, csrf: string) =>
  jsonPost<unknown>(`/console/api/user/webhooks/dlq/${encodeURIComponent(id)}/replay`, {}, csrf);

// User Credentials & Endpoints
export const issueUserStsCredentials = (req: StsCredentialsRequest, csrf: string) =>
  jsonPost<StsCredentialsResponse>('/console/api/user/sts/credentials', req, csrf);

export const getUserEndpoints = (options?: RequestOptions) =>
  request<UserEndpointsResponse>('/console/api/user/endpoints', options);

export function buildBranchHeaders(
  branchName?: string | null,
  asOfMs?: number | null,
): Record<string, string> {
  const headers: Record<string, string> = {};
  const trimmed = branchName?.trim();
  if (trimmed && trimmed !== 'main') {
    headers['x-gamja-branch'] = trimmed;
  }
  if (typeof asOfMs === 'number' && Number.isFinite(asOfMs) && asOfMs > 0) {
    headers['x-gamja-as-of-ms'] = String(Math.floor(asOfMs));
  }
  return headers;
}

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

export const createAdminBranch = (payload: CreateBranchRequest, csrf: string) =>
  jsonPost<BranchRef>('/console/api/admin/branches', payload, csrf);

export const diffAdminBranches = (payload: DiffBranchRequest, csrf: string) =>
  jsonPost<BranchDiffResponse>('/console/api/admin/branches/diff', payload, csrf);

export const mergeAdminBranch = (payload: MergeBranchRequest, csrf: string) =>
  jsonPost<MergeReport>('/console/api/admin/branches/merge', payload, csrf);

export const deleteAdminBranch = (branchId: string, csrf: string) =>
  jsonPost<{ deleted: boolean; branch_id: string }>(
    '/console/api/admin/branches/delete',
    { branch_id: branchId },
    csrf,
  );

export const resolveAdminAsOf = (asOf: AsOfPoint, csrf: string) =>
  jsonPost<{ generation: number }>('/console/api/admin/branches/resolve-as-of', { as_of: asOf }, csrf);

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

export const createUserBranch = (payload: CreateBranchRequest, csrf: string) =>
  jsonPost<BranchRef>('/console/api/user/branches', payload, csrf);

export const diffUserBranches = (payload: DiffBranchRequest, csrf: string) =>
  jsonPost<BranchDiffResponse>('/console/api/user/branches/diff', payload, csrf);

export const mergeUserBranch = (payload: MergeBranchRequest, csrf: string) =>
  jsonPost<MergeReport>('/console/api/user/branches/merge', payload, csrf);

export const deleteUserBranch = (branchId: string, csrf: string) =>
  jsonPost<{ deleted: boolean; branch_id: string }>(
    '/console/api/user/branches/delete',
    { branch_id: branchId },
    csrf,
  );

export const resolveUserAsOf = (asOf: AsOfPoint, csrf: string) =>
  jsonPost<{ generation: number }>('/console/api/user/branches/resolve-as-of', { as_of: asOf }, csrf);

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

export const createAdminProjection = (payload: CreateProjectionRequest, csrf: string) =>
  jsonPost<ProjectionRef>('/console/api/admin/projections/create', payload, csrf);

export const deleteAdminProjection = (projectionId: string, csrf: string) =>
  jsonPost<{ deleted: boolean; projection_id: string }>(
    `/console/api/admin/projections/${encodeURIComponent(projectionId)}/delete`,
    {},
    csrf,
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

export const createUserProjection = (payload: CreateProjectionRequest, csrf: string) =>
  jsonPost<ProjectionRef>('/console/api/user/projections/create', payload, csrf);

export const deleteUserProjection = (projectionId: string, csrf: string) =>
  jsonPost<{ deleted: boolean; projection_id: string }>(
    `/console/api/user/projections/${encodeURIComponent(projectionId)}/delete`,
    {},
    csrf,
  );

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

export const upsertAdminAutoRag = (payload: CreateAutoRagPolicyRequest, csrf: string) =>
  jsonPost<AutoRagStatusReply>('/console/api/admin/autorag/create', payload, csrf);

export const deleteAdminAutoRag = (policyId: string, csrf: string) =>
  jsonPost<{ deleted: boolean; policy_id: string }>(
    `/console/api/admin/autorag/${encodeURIComponent(policyId)}/delete`,
    {},
    csrf,
  );

export const replayAdminAutoRagDlq = (policyId: string, csrf: string, entryId?: string) =>
  jsonPost<AutoRagReplayResponse>(
    `/console/api/admin/autorag/${encodeURIComponent(policyId)}/dlq/replay`,
    entryId ? { entry_id: entryId } : {},
    csrf,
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

export const upsertUserAutoRag = (payload: CreateAutoRagPolicyRequest, csrf: string) =>
  jsonPost<AutoRagStatusReply>('/console/api/user/autorag/create', payload, csrf);

export const deleteUserAutoRag = (policyId: string, csrf: string) =>
  jsonPost<{ deleted: boolean; policy_id: string }>(
    `/console/api/user/autorag/${encodeURIComponent(policyId)}/delete`,
    {},
    csrf,
  );

export const replayUserAutoRagDlq = (policyId: string, csrf: string, entryId?: string) =>
  jsonPost<AutoRagReplayResponse>(
    `/console/api/user/autorag/${encodeURIComponent(policyId)}/dlq/replay`,
    entryId ? { entry_id: entryId } : {},
    csrf,
  );

// Ransomware Shield & WORM Locks (Admin only)
export const getShieldStatus = (options?: RequestOptions) =>
  request<import('./types').ShieldStatusReply>('/console/api/admin/shield/status', options);

export const updateShieldPolicy = (policy: import('./types').ShieldPolicy, csrf: string) =>
  jsonPost<import('./types').ShieldPolicy>('/console/api/admin/shield/policy', policy, csrf);

export const sealShieldWorm = (req: import('./types').SealWormRequest, csrf: string) =>
  jsonPost<import('./types').WormLockRecord>('/console/api/admin/shield/worm/seal', req, csrf);

export const restoreShieldWorm = (req: import('./types').RestoreWormRequest, csrf: string) =>
  jsonPost<import('./types').RestoreWormReply>('/console/api/admin/shield/worm/restore', req, csrf);

export const quarantineShieldPrincipal = (req: import('./types').QuarantineRequest, csrf: string) =>
  jsonPost<import('./types').QuarantinedPrincipal>('/console/api/admin/shield/quarantine', req, csrf);

export const unquarantineShieldPrincipal = (principalId: string, csrf: string) =>
  jsonPost<import('./types').UnquarantineReply>(
    '/console/api/admin/shield/unquarantine',
    { principal_id: principalId },
    csrf,
  );
