import {
  getAdminExternalAuth,
  getAuthStatus,
  getErasureStatus,
  getOpsPreflight,
  getSnapshot,
  request,
  rotateAdminScimToken,
  saveAdminExternalAuth,
  testAdminOidcDiscovery,
} from '@/lib/api';
import type {
  AuthStatus,
  ExternalAuthConfig,
  PreflightReport,
  Snapshot,
} from '@/lib/types';
import type {
  ExtendedErasureStatus,
  IlmPolicy,
  NormalizedExternalAuthState,
  OidcDiscoveryTestResp,
  OidcPreset,
  ScimRotateTokenResp,
  SnapshotSchedule,
  TenantQuota,
} from './types';

function coercePreset(raw: unknown): OidcPreset {
  if (raw === 'okta' || raw === 'google' || raw === 'entra' || raw === 'keycloak') {
    return raw;
  }
  return 'custom';
}

export function normalizeExternalAuth(
  ext: ExternalAuthConfig | null | undefined,
  authStatus: AuthStatus | null | undefined,
): NormalizedExternalAuthState {
  const raw = ext as Record<string, unknown> | null | undefined;
  const oidcRaw = (raw?.oidc as Record<string, unknown> | undefined) ?? undefined;
  const samlRaw = (raw?.saml as Record<string, unknown> | undefined) ?? undefined;
  const scimRaw = (raw?.scim as Record<string, unknown> | undefined) ?? undefined;

  return {
    oidc: {
      enabled: Boolean(oidcRaw?.enabled ?? authStatus?.oidc_configured),
      preset: coercePreset(oidcRaw?.preset),
      issuer_url: String(oidcRaw?.issuer_url ?? oidcRaw?.issuer ?? authStatus?.oidc_issuer ?? ''),
      client_id: String(oidcRaw?.client_id ?? ''),
      client_secret_masked:
        typeof oidcRaw?.client_secret_masked === 'string' ? oidcRaw.client_secret_masked : null,
      admin_claim: String(oidcRaw?.admin_claim ?? 'groups'),
      admin_value: String(oidcRaw?.admin_value ?? ''),
    },
    saml: {
      enabled: Boolean(samlRaw?.enabled ?? authStatus?.saml_configured),
      idp_metadata_url: String(samlRaw?.idp_metadata_url ?? samlRaw?.metadata_url ?? ''),
      idp_metadata_xml: String(samlRaw?.idp_metadata_xml ?? ''),
      sp_entity_id: String(samlRaw?.sp_entity_id ?? samlRaw?.entity_id ?? authStatus?.saml_entity_id ?? ''),
      acs_url: String(samlRaw?.acs_url ?? '/auth/saml/acs'),
    },
    scim: {
      enabled: Boolean(scimRaw?.enabled ?? authStatus?.scim_configured),
      token_masked: typeof scimRaw?.token_masked === 'string' ? scimRaw.token_masked : null,
      scim_endpoint: String(scimRaw?.scim_endpoint ?? scimRaw?.endpoint ?? '/scim/v2'),
    },
    updated_at_ms: typeof raw?.updated_at_ms === 'number' ? raw.updated_at_ms : 0,
  };
}

export async function loadExternalAuthState(): Promise<{
  state: NormalizedExternalAuthState;
  authStatus: AuthStatus | null;
}> {
  const [extRes, statusRes] = await Promise.allSettled([
    getAdminExternalAuth(),
    getAuthStatus(),
  ]);
  const ext = extRes.status === 'fulfilled' ? extRes.value : null;
  const authStatus = statusRes.status === 'fulfilled' ? statusRes.value : null;
  return {
    state: normalizeExternalAuth(ext, authStatus),
    authStatus,
  };
}

export async function saveExternalAuthState(
  _section: 'oidc' | 'saml' | 'scim',
  state: NormalizedExternalAuthState,
  oidcSecretOverride: string,
  csrfToken: string,
): Promise<NormalizedExternalAuthState> {
  const updated = await saveAdminExternalAuth(
    {
      oidc: {
        enabled: state.oidc.enabled,
        preset: state.oidc.preset,
        issuer_url: state.oidc.issuer_url.trim(),
        client_id: state.oidc.client_id.trim(),
        client_secret: oidcSecretOverride.trim() ? oidcSecretOverride.trim() : null,
        admin_claim: state.oidc.admin_claim.trim(),
        admin_value: state.oidc.admin_value.trim(),
      },
      saml: {
        enabled: state.saml.enabled,
        idp_metadata_url: state.saml.idp_metadata_url.trim() || null,
        idp_metadata_xml: state.saml.idp_metadata_xml.trim() || null,
        sp_entity_id: state.saml.sp_entity_id.trim() || null,
      },
      scim: {
        enabled: state.scim.enabled,
      },
    },
    csrfToken,
  );
  return normalizeExternalAuth(updated, null);
}

export function testOidcDiscovery(
  issuerUrl: string,
  csrfToken: string,
): Promise<OidcDiscoveryTestResp> {
  return testAdminOidcDiscovery(issuerUrl, csrfToken);
}

export function rotateScimToken(csrfToken: string): Promise<ScimRotateTokenResp> {
  return rotateAdminScimToken(csrfToken);
}

export async function loadNodeSnapshotSafe(): Promise<Snapshot | null> {
  try {
    return await getSnapshot();
  } catch {
    return null;
  }
}

export async function loadQuotas(): Promise<TenantQuota[]> {
  const res = await request<{ quotas: TenantQuota[] }>('/console/api/ops/quotas');
  return Array.isArray(res?.quotas) ? res.quotas : [];
}

export function saveQuota(quota: TenantQuota, csrfToken: string): Promise<TenantQuota> {
  return request<TenantQuota>('/console/api/ops/quotas', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(quota),
  });
}

export async function loadIlmPolicies(): Promise<IlmPolicy[]> {
  const res = await request<{ policies: IlmPolicy[] }>('/console/api/ops/ilm');
  return Array.isArray(res?.policies) ? res.policies : [];
}

export function saveIlmPolicy(policy: IlmPolicy, csrfToken: string): Promise<IlmPolicy> {
  return request<IlmPolicy>('/console/api/ops/ilm', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(policy),
  });
}

export async function loadBackupSchedules(): Promise<SnapshotSchedule[]> {
  const res = await request<{ schedules: SnapshotSchedule[] }>('/console/api/ops/backups/schedules');
  return Array.isArray(res?.schedules) ? res.schedules : [];
}

export function saveBackupSchedule(
  schedule: SnapshotSchedule,
  csrfToken: string,
): Promise<SnapshotSchedule> {
  return request<SnapshotSchedule>('/console/api/ops/backups/schedules', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(schedule),
  });
}

export async function loadTopologyExtras(): Promise<{
  erasure: ExtendedErasureStatus | null;
  preflight: PreflightReport | null;
}> {
  const [erasureRes, preflightRes] = await Promise.allSettled([
    getErasureStatus(),
    getOpsPreflight(),
  ]);
  return {
    erasure:
      erasureRes.status === 'fulfilled'
        ? (erasureRes.value as unknown as ExtendedErasureStatus)
        : null,
    preflight: preflightRes.status === 'fulfilled' ? preflightRes.value : null,
  };
}
