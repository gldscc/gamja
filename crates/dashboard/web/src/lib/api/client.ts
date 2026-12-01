export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message?: string) {
    super(message || `Request failed (${status})`);
    this.name = 'ApiError';
    this.status = status;
  }
}

export interface RequestOptions extends Omit<RequestInit, 'headers' | 'signal'> {
  timeoutMs?: number;
  responseType?: 'json' | 'text';
  headers?: Record<string, string>;
  csrf?: string;
  branchName?: string | null;
  asOfMs?: number | null;
  signal?: AbortSignal;
}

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
    signal: externalSignal,
    ...fetchOptions
  } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const abort = () => controller.abort(externalSignal?.reason);
  externalSignal?.addEventListener('abort', abort, { once: true });
  if (externalSignal?.aborted) abort();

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
    externalSignal?.removeEventListener('abort', abort);
  }
}

export function fetchJson<T>(path: string, options: RequestOptions = {}): Promise<T> {
  return request<T>(path, { ...options, responseType: 'json' });
}

export function jsonRequest<T>(
  method: 'POST' | 'PUT',
  path: string,
  body: unknown,
  csrf: string,
  options: RequestOptions = {},
): Promise<T> {
  return fetchJson<T>(path, {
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

export function jsonPost<T>(
  path: string,
  body: unknown,
  csrf: string,
  options: RequestOptions = {},
): Promise<T> {
  return jsonRequest<T>('POST', path, body, csrf, options);
}

export function jsonPut<T>(
  path: string,
  body: unknown,
  csrf: string,
  options: RequestOptions = {},
): Promise<T> {
  return jsonRequest<T>('PUT', path, body, csrf, options);
}

export async function withNotFoundFallback<T>(
  primary: () => Promise<T>,
  fallback: () => Promise<T>,
): Promise<T> {
  try {
    return await primary();
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
      return fallback();
    }
    throw err;
  }
}
