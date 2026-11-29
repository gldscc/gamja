export interface ViewerTarget {
  id?: string;
  name: string;
  access: 'full' | 'read_write' | 'read_only' | string;
  read_only: boolean;
  allow_patterns: string[];
  deny_patterns: string[];
}

export interface ViewerSpace {
  accessible: boolean;
  count: number;
  targets: ViewerTarget[];
  configured?: boolean;
  can_pull?: boolean;
  can_push?: boolean;
}

export interface ViewerRule {
  resource: string;
  action: string;
  object: string;
  effect: string;
  source?: string;
}

export interface ViewerRange {
  display_name?: string;
  email?: string;
  provider?: string;
  access_level?: 'full_admin' | 'scoped_admin' | 'scoped_editor' | 'read_only' | 'restricted' | string;
  roles?: string[];
  groups?: string[];
  scim_managed?: boolean;
  scim_active?: boolean;
  spaces?: {
    buckets?: ViewerSpace;
    files?: ViewerSpace;
    registry?: ViewerSpace;
  };
  rules?: ViewerRule[];
}

export interface Session {
  csrf_token: string;
  expires_at: number;
  is_admin: boolean;
  principal: string;
  provider: string | null;
  role: string | null;
  permissions_revision: string | number;
  viewer_range: ViewerRange | null;
}

export interface AuthStatus {
  rbac_configured: boolean;
  rbac_scopes: string[];
  rbac_revision: string | null;
  oidc_configured: boolean;
  oidc_issuer: string | null;
  saml_configured: boolean;
  saml_label: string | null;
  saml_entity_id: string | null;
  scim_configured: boolean;
  local_admin_initialized: boolean;
  local_admin_disabled: boolean;
}

export type OidcPreset = 'okta' | 'google' | 'entra' | 'keycloak' | 'custom';

export interface OidcExternalAuthConfig {
  enabled: boolean;
  preset: OidcPreset;
  issuer_url: string;
  client_id: string;
  client_secret_masked: string | null;
  admin_claim: string;
  admin_value: string;
}

export interface SamlExternalAuthConfig {
  enabled: boolean;
  idp_metadata_url: string | null;
  idp_metadata_xml: string | null;
  sp_entity_id: string | null;
  acs_url: string | null;
}

export interface ScimExternalAuthConfig {
  enabled: boolean;
  token_masked: string | null;
  scim_endpoint: string | null;
}

export interface ExternalAuthConfig {
  oidc: OidcExternalAuthConfig;
  saml: SamlExternalAuthConfig;
  scim: ScimExternalAuthConfig;
  updated_at_ms: number;
}

export interface ExternalAuthUpsertReq {
  oidc: {
    enabled: boolean;
    preset: OidcPreset;
    issuer_url: string;
    client_id: string;
    client_secret?: string | null;
    admin_claim: string;
    admin_value: string;
  };
  saml: {
    enabled: boolean;
    idp_metadata_url?: string | null;
    idp_metadata_xml?: string | null;
    sp_entity_id?: string | null;
  };
  scim: {
    enabled: boolean;
  };
}

export interface OidcDiscoveryTestResp {
  ok: boolean;
  issuer?: string | null;
  authorization_endpoint?: string | null;
  token_endpoint?: string | null;
  jwks_uri?: string | null;
  error?: string | null;
}

export interface ScimRotateTokenResp {
  token: string;
  token_masked: string;
}

export interface RbacSettings {
  scopes: string[];
  default_role: string | null;
  policy_csv: string;
}

export interface RbacPolicy {
  configured: boolean;
  revision?: string;
  settings?: RbacSettings;
}

export interface ScimUser {
  id: string;
  user_name: string;
  display_name?: string;
  email?: string;
  active: boolean;
  groups: string[];
}

export interface ScimGroup {
  id: string;
  display_name: string;
  members: string[];
}

export interface ScimToken {
  id: string;
  name: string;
  prefix: string;
  revoked: boolean;
  created_at?: number;
}

export interface IssuedScimToken {
  id: string;
  name: string;
  token: string;
  prefix: string;
}

export interface ScimDirectory {
  scim_enabled: boolean;
  users: ScimUser[];
  groups: ScimGroup[];
  tokens: ScimToken[];
}

export interface AuditEntry {
  seq: number;
  timestamp_ms: number;
  actor: string;
  actor_role: string;
  action: string;
  target: string;
  outcome?: string | null;
  detail?: string | null;
  entry_hash?: string | null;
}

export interface AuditLogReply {
  head_seq: number;
  head_hash?: string;
  entries: AuditEntry[];
}

export interface DavCredentialsResponse {
  username: string;
  password: string;
  expires_at?: number;
}

export interface StsCredentialsRequest {
  duration_secs: number;
  scope: 'all' | 's3' | 'dynamodb' | string;
  role_session_name?: string;
}

export interface StsCredentialsResponse {
  access_key_id: string;
  secret_access_key: string;
  session_token: string;
  expiration: string | number;
  scope?: string;
  arn?: string | null;
}

export interface ShieldPolicy {
  enabled: boolean;
  compression_ratio_floor: number;
  min_burst_ops: number;
  min_burst_bytes: number;
  window_secs: number;
  auto_worm_freeze: boolean;
  auto_quarantine_principal: boolean;
  worm_retain_secs: number;
  exempt_principals: string[];
  exempt_buckets: string[];
}

export interface WormLockRecord {
  lock_id: string;
  scope: string;
  snapshot_id: string;
  branch_id?: string | null;
  base_generation: number;
  retain_until_ms: number;
  sealed_at_ms: number;
  reason: string;
  principal_id: string;
  sealed_by: string;
}

export interface QuarantinedPrincipal {
  principal_id: string;
  reason: string;
  incident_id: string;
  worm_lock_id?: string | null;
  quarantined_at_ms: number;
  quarantined_by: string;
}

export interface ShieldStatusReply {
  policy: ShieldPolicy;
  active_worm_locks: WormLockRecord[];
  quarantined_principals: QuarantinedPrincipal[];
  suspected_alerts_total: number;
}

export interface SealWormRequest {
  lock_id?: string | null;
  scope: string;
  snapshot_id: string;
  branch_id?: string | null;
  base_generation: number;
  retain_secs: number;
  principal_id: string;
  reason: string;
}

export interface RestoreWormRequest {
  lock_id: string;
  target_scope?: string | null;
  target_generation?: number | null;
  reason?: string | null;
}

export interface RestoreWormReply {
  restored: boolean;
  lock: WormLockRecord;
  target_scope: string;
  target_generation: number;
  restored_at_ms: number;
}

export interface QuarantineRequest {
  principal_id: string;
  reason: string;
  incident_id?: string | null;
  worm_lock_id?: string | null;
}

export interface UnquarantineReply {
  unquarantined: boolean;
  principal: QuarantinedPrincipal;
}
