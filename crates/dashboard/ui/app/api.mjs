export class ApiError extends Error {
  constructor(status) {
    super(`Request failed (${status})`);
    this.status = status;
  }
}
export async function request(path, options = {}) {
  const { timeoutMs = 12000, responseType = 'json', ...fetchOptions } = options;
  const controller = new AbortController(),
    timer = setTimeout(() => controller.abort(), timeoutMs);
  const abort = () => controller.abort();
  options.signal?.addEventListener('abort', abort, { once: true });
  if (options.signal?.aborted) controller.abort();
  try {
    const response = await fetch(path, {
      ...fetchOptions,
      credentials: 'same-origin',
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status === 204) return null;
    return responseType === 'text' ? await response.text() : await response.json();
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', abort);
  }
}
export const getSession = (options) => request('/auth/session', options);
export const getAuthStatus = (options) => request('/auth/status', options);
export const getSnapshot = (options) => request('/console/api/snapshot', options);
export const getClusterSnapshot = (options) => request('/console/api/cluster/snapshot', options);
export const getAuditLog = ({ after_seq = 0, limit = 64 } = {}, options = {}) =>
  request(
    `/console/api/admin/audit?${new URLSearchParams({
      after_seq: String(after_seq),
      limit: String(limit),
    })}`,
    options,
  );
export const previewAdminOp = (op, csrf) =>
  request('/console/api/admin/ops/preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({ op }),
  });
export const executeAdminOp = (op, confirmationToken, confirmTarget, csrf) =>
  request('/console/api/admin/ops', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({
      op,
      confirmation_token: confirmationToken,
      confirm_target: confirmTarget,
    }),
  });
export const operate = (command, confirmation, csrf) =>
  request('/console/api/operations', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({ command, confirmation }),
  });
export const previewPlacement = (file, csrf) =>
  request('/console/api/placement/preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: file,
    responseType: 'text',
  });
export const login = (password) =>
  request('/auth/local/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password }),
  });
export const logout = (csrf) =>
  request('/auth/logout', { method: 'POST', headers: { 'X-CSRF-Token': csrf } });

export const getCatalog = (
  { bucket, prefix = '', after = null, limit = 20, folders = true } = {},
  options = {},
) => {
  const { csrf, ...requestOptions } = options;
  if (!bucket) return request('/console/api/user/catalog', requestOptions);
  return request('/console/api/user/catalog', {
    ...requestOptions,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf || '' },
    body: JSON.stringify({ bucket, prefix, after, limit, folders }),
  });
};
export const getRbac = () => request('/auth/rbac');
export const saveRbac = (settings, csrf) =>
  request('/auth/rbac', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(settings),
  });
export const simulateRbac = (payload, csrf) =>
  request('/auth/rbac/simulate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(payload),
  });
export const getDirectory = (options) => request('/auth/directory', options);
export const createScimToken = (name, csrf) =>
  request('/auth/scim/tokens', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({ name }),
  });
export const revokeScimToken = (id, csrf) =>
  request('/auth/scim/tokens/revoke', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({ id }),
  });
export const setScimUserActive = (id, active, csrf) =>
  request('/auth/scim/users/status', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({ id, active }),
  });

export const getShares = (options) => request('/console/api/user/files/shares', options);
export const getUserUsage = (options = {}) => request('/console/api/user/usage', options);
export const listFiles = (query, options = {}) => {
  const { csrf, ...rest } = options;
  return request('/console/api/user/files/list', {
    ...rest,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf || '' },
    body: JSON.stringify({ ...query, limit: 20 }),
  });
};
export const mkdir = (share, path, csrf, kind = 'files') =>
  request(`/console/api/user/${kind}/mkdir`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({ share, path }),
  });
export function uploadFile(
  share,
  path,
  file,
  csrf,
  { kind = 'files', expectedVersion = null, signal, onProgress } = {},
) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const abort = () => xhr.abort();
    xhr.open('POST', `/console/api/user/${kind}/upload?` + new URLSearchParams({ share, path }));
    xhr.withCredentials = true;
    xhr.timeout = 600000;
    xhr.setRequestHeader('X-CSRF-Token', csrf);
    if (expectedVersion) xhr.setRequestHeader('If-Match', `"${expectedVersion}"`);
    xhr.setRequestHeader('Content-Type', file.type || 'application/octet-stream');
    xhr.responseType = 'json';
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress?.(e.loaded / e.total);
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

export const storageCommand = (command, csrf, kind = 'files', options = {}) =>
  request('/console/api/user/' + kind + '/command', {
    ...options,
    timeoutMs: 600000,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(command),
  });

export const getRegistry = (
  { repository = null, reference = null, manifests = false, prefix = '', after = null } = {},
  options = {},
) => {
  const { csrf, ...rest } = options;
  return request('/console/api/user/registry/query', {
    ...rest,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf || '' },
    body: JSON.stringify({ repository, reference, manifests, prefix, after }),
  });
};
export const registryCommand = (command, csrf, options = {}) =>
  request('/console/api/user/registry/command', {
    ...options,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(command),
  });

export const containerCommand = (command, csrf, options = {}) =>
  request('/console/api/user/containers', {
    ...options,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(command),
  });

export const getErasureStatus = (options) => request('/console/api/ops/erasure', options);
export const getOpsTelemetry = (window = '1m', options) =>
  request(`/console/api/ops/telemetry?${new URLSearchParams({ window })}`, options);
export const getOutboxEvents = ({ since_seq = 0, limit = 50 } = {}, options = {}) =>
  request(
    `/console/api/events/outbox?${new URLSearchParams({
      since_seq: String(since_seq),
      limit: String(limit),
    })}`,
    options,
  );
export const getHooks = (options) => request('/console/api/hooks', options);
export const upsertHook = (hook, csrf) =>
  request('/console/api/hooks', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(hook),
  });
export const deleteHook = (id, csrf) =>
  request(`/console/api/hooks/${encodeURIComponent(id)}/delete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: '{}',
  });
export const testHook = (payload, csrf) =>
  request('/console/api/hooks/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(payload),
  });
export const getHookDlq = (options) => request('/console/api/hooks/dlq', options);
export const replayHookDlq = (id, csrf) =>
  request(`/console/api/hooks/dlq/${encodeURIComponent(id)}/replay`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: '{}',
  });
export const getAutopilotStatus = (options) => request('/console/api/autopilot/status', options);
export const askAutopilot = (question, csrf, context = null) =>
  request('/console/api/autopilot/ask', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(context ? { question, context } : { question }),
  });
export const ingestAutopilotTicket = (payload, csrf) =>
  request('/console/api/autopilot/tickets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(payload),
  });
export const approveAutopilotCard = (id, csrf) =>
  request(`/console/api/autopilot/approvals/${encodeURIComponent(id)}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: '{}',
  });
export const rejectAutopilotCard = (id, reason, csrf) =>
  request(`/console/api/autopilot/approvals/${encodeURIComponent(id)}/reject`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({ reason }),
  });

export const hybridSearchTable = (tableName, payload, csrf) =>
  request(`/console/api/tables/${encodeURIComponent(tableName)}/hybrid-search`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(payload),
  });

export const multiVecSearchTable = (tableName, payload, csrf) =>
  request(`/console/api/tables/${encodeURIComponent(tableName)}/multivec-search`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(payload),
  });
