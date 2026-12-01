import type {
  AuditLogReply,
  AuthStatus,
  DavCredentialsResponse,
  ExternalAuthConfig,
  ExternalAuthUpsertReq,
  OidcDiscoveryTestResp,
  QuarantinedPrincipal,
  QuarantineRequest,
  RestoreWormReply,
  RestoreWormRequest,
  ScimRotateTokenResp,
  SealWormRequest,
  Session,
  ShieldPolicy,
  ShieldStatusReply,
  StsCredentialsRequest,
  StsCredentialsResponse,
  UnquarantineReply,
  UserEndpointsResponse,
  WormLockRecord,
} from '../types';
import { fetchJson, jsonPost, jsonPut, request, type RequestOptions } from './client';

// Session & Authentication
export const getSession = (options?: RequestOptions) =>
  fetchJson<Session>('/auth/session', options);
export const getAuthStatus = (options?: RequestOptions) =>
  fetchJson<AuthStatus>('/auth/status', options);

export const login = (password: string, options?: RequestOptions) =>
  fetchJson<Session>('/auth/local/login', {
    ...options,
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password }),
  });

export const logout = (csrf: string, options?: RequestOptions) =>
  request<null>('/auth/logout', {
    ...options,
    method: 'POST',
    headers: { 'X-CSRF-Token': csrf },
  });

export const createDavCredentials = (csrf: string, options?: RequestOptions) =>
  jsonPost<DavCredentialsResponse>('/auth/dav/credentials', {}, csrf, options);

// External Auth Admin API
export const getAdminExternalAuth = (options?: RequestOptions) =>
  fetchJson<ExternalAuthConfig>('/console/api/admin/auth/config', options);
export const saveAdminExternalAuth = (
  payload: ExternalAuthUpsertReq,
  csrf: string,
  options?: RequestOptions,
) => jsonPut<ExternalAuthConfig>('/console/api/admin/auth/config', payload, csrf, options);
export const testAdminOidcDiscovery = (
  issuerUrl: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<OidcDiscoveryTestResp>(
    '/console/api/admin/auth/oidc/test',
    { issuer_url: issuerUrl.trim() },
    csrf,
    options,
  );
export const rotateAdminScimToken = (csrf: string, options?: RequestOptions) =>
  jsonPost<ScimRotateTokenResp>('/console/api/admin/auth/scim/rotate', {}, csrf, options);

// Audit Log
export const getAuditLog = (
  { after_seq = 0, limit = 64 }: { after_seq?: number; limit?: number } = {},
  options: RequestOptions = {},
) =>
  fetchJson<AuditLogReply>(
    `/console/api/admin/audit?${new URLSearchParams({
      after_seq: String(after_seq),
      limit: String(limit),
    })}`,
    options,
  );

// User Credentials & Endpoints
export const issueUserStsCredentials = (
  req: StsCredentialsRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<StsCredentialsResponse>('/console/api/user/sts/credentials', req, csrf, options);

export const getUserEndpoints = (options?: RequestOptions) =>
  fetchJson<UserEndpointsResponse>('/console/api/user/endpoints', options);

// Ransomware Shield & WORM Locks (Admin only)
export const getShieldStatus = (options?: RequestOptions) =>
  fetchJson<ShieldStatusReply>('/console/api/admin/shield/status', options);

export const updateShieldPolicy = (
  policy: ShieldPolicy,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<ShieldPolicy>('/console/api/admin/shield/policy', policy, csrf, options);

export const sealShieldWorm = (
  req: SealWormRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<WormLockRecord>('/console/api/admin/shield/worm/seal', req, csrf, options);

export const restoreShieldWorm = (
  req: RestoreWormRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<RestoreWormReply>('/console/api/admin/shield/worm/restore', req, csrf, options);

export const quarantineShieldPrincipal = (
  req: QuarantineRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<QuarantinedPrincipal>('/console/api/admin/shield/quarantine', req, csrf, options);

export const unquarantineShieldPrincipal = (
  principalId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<UnquarantineReply>(
    '/console/api/admin/shield/unquarantine',
    { principal_id: principalId },
    csrf,
    options,
  );
