import { t } from '@/lib/i18n';
import type {
  AdminOpPreviewReply,
  QuarantinedPrincipal,
  ShieldPolicy,
  WormLockRecord,
} from '@/lib/types';

export const DEFAULT_SHIELD_POLICY: ShieldPolicy = {
  enabled: true,
  compression_ratio_floor: 0.96,
  min_burst_ops: 32,
  min_burst_bytes: 1_048_576,
  window_secs: 30,
  auto_worm_freeze: true,
  auto_quarantine_principal: true,
  worm_retain_secs: 86_400,
  exempt_principals: [],
  exempt_buckets: [],
};

export type GuardedShieldAction =
  | { kind: 'restore_worm'; lock: WormLockRecord }
  | { kind: 'release_quarantine'; principal: QuarantinedPrincipal };

export function parseExemptList(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export function normalizeShieldPolicy(policy: ShieldPolicy): ShieldPolicy {
  return {
    ...policy,
    exempt_principals: policy.exempt_principals ?? [],
    exempt_buckets: policy.exempt_buckets ?? [],
  };
}

export function buildShieldGuardedPreview(
  action: GuardedShieldAction | null,
): AdminOpPreviewReply | null {
  if (!action) return null;
  const expiresAt = Math.floor(Date.now() / 1000) + 60;
  if (action.kind === 'restore_worm') {
    const { lock } = action;
    return {
      action: 'RestoreWormSnapshot',
      target: lock.lock_id,
      impact: t('shield.impact_restore', {
        scope: lock.scope,
        lock: lock.lock_id,
        snapshot: lock.snapshot_id,
        gen: lock.base_generation,
      }),
      confirmation_digest: `${lock.lock_id}:${lock.base_generation}`,
      confirmation_token: `shield-restore-${lock.lock_id}`,
      expected_confirmation: lock.lock_id,
      expires_at: expiresAt,
      ttl_seconds: 60,
    };
  }
  const { principal } = action;
  return {
    action: 'UnquarantinePrincipal',
    target: principal.principal_id,
    impact: t('shield.impact_release', {
      principal: principal.principal_id,
      incident: principal.incident_id,
    }),
    confirmation_digest: `${principal.principal_id}:${principal.incident_id}`,
    confirmation_token: `shield-release-${principal.principal_id}`,
    expected_confirmation: principal.principal_id,
    expires_at: expiresAt,
    ttl_seconds: 60,
  };
}
