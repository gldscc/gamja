import * as React from 'react';
import { Lock, RotateCcw, ShieldAlert, ShieldCheck, UserX } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ApiError,
  getShieldStatus,
  restoreShieldWorm,
  unquarantineShieldPrincipal,
  updateShieldPolicy,
} from '@/lib/api';
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  AdminOpPreviewReply,
  QuarantinedPrincipal,
  ShieldPolicy,
  ShieldStatusReply,
  WormLockRecord,
} from '@/lib/types';

const DEFAULT_POLICY: ShieldPolicy = {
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

function parseExemptList(raw: string): string[] {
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

function normalizePolicy(policy: ShieldPolicy): ShieldPolicy {
  return {
    ...policy,
    exempt_principals: policy.exempt_principals ?? [],
    exempt_buckets: policy.exempt_buckets ?? [],
  };
}

type GuardedShieldAction =
  | { kind: 'restore_worm'; lock: WormLockRecord }
  | { kind: 'release_quarantine'; principal: QuarantinedPrincipal };

export interface ShieldSectionProps {
  csrfToken: string;
}

export function ShieldSection({ csrfToken }: ShieldSectionProps) {
  const { toast } = useToast();
  const [status, setStatus] = React.useState<ShieldStatusReply>({
    policy: DEFAULT_POLICY,
    active_worm_locks: [],
    quarantined_principals: [],
    suspected_alerts_total: 0,
  });
  const [policyDraft, setPolicyDraft] = React.useState<ShieldPolicy>(DEFAULT_POLICY);
  const [exemptPrincipalsText, setExemptPrincipalsText] = React.useState('');
  const [exemptBucketsText, setExemptBucketsText] = React.useState('');
  const [savingPolicy, setSavingPolicy] = React.useState(false);

  const [wormPage, setWormPage] = React.useState(1);
  const [wormPageSize, setWormPageSize] = React.useState(5);
  const [quarPage, setQuarPage] = React.useState(1);
  const [quarPageSize, setQuarPageSize] = React.useState(5);

  const [pendingAction, setPendingAction] = React.useState<GuardedShieldAction | null>(null);

  const syncPolicyDraft = React.useCallback((nextPolicy: ShieldPolicy) => {
    const normalized = normalizePolicy(nextPolicy);
    setPolicyDraft(normalized);
    setExemptPrincipalsText(normalized.exempt_principals.join(', '));
    setExemptBucketsText(normalized.exempt_buckets.join(', '));
  }, []);

  const refreshStatus = React.useCallback(async () => {
    try {
      const next = await getShieldStatus();
      const normalizedPolicy = normalizePolicy(next.policy);
      setStatus({ ...next, policy: normalizedPolicy });
      syncPolicyDraft(normalizedPolicy);
    } catch {
      // Keep default/last state if shield status endpoint is unavailable.
    }
  }, [syncPolicyDraft]);

  React.useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  async function handleSavePolicy() {
    setSavingPolicy(true);
    try {
      const nextPolicy: ShieldPolicy = {
        ...policyDraft,
        exempt_principals: parseExemptList(exemptPrincipalsText),
        exempt_buckets: parseExemptList(exemptBucketsText),
      };
      const saved = normalizePolicy(await updateShieldPolicy(nextPolicy, csrfToken));
      syncPolicyDraft(saved);
      setStatus((prev) => ({ ...prev, policy: saved }));
      toast('Saved Ransomware Shield policy', 'success');
    } catch (err) {
      toast(
        err instanceof ApiError ? `Save failed (${err.status})` : 'Failed to save shield policy',
        'error',
      );
    } finally {
      setSavingPolicy(false);
    }
  }

  const guardedPreview: AdminOpPreviewReply | null = React.useMemo(() => {
    if (!pendingAction) return null;
    if (pendingAction.kind === 'restore_worm') {
      const { lock } = pendingAction;
      return {
        action: 'RestoreWormSnapshot',
        target: lock.lock_id,
        impact: `Restore '${lock.scope}' to verified immutable WORM lock '${lock.lock_id}' (snapshot '${lock.snapshot_id}', gen ${lock.base_generation}).`,
        confirmation_digest: `${lock.lock_id}:${lock.base_generation}`,
        confirmation_token: `shield-restore-${lock.lock_id}`,
        expected_confirmation: lock.lock_id,
        expires_at: Math.floor(Date.now() / 1000) + 60,
        ttl_seconds: 60,
      };
    }
    const { principal } = pendingAction;
    return {
      action: 'UnquarantinePrincipal',
      target: principal.principal_id,
      impact: `Release quarantined principal '${principal.principal_id}' (incident '${principal.incident_id}') across Console and gateway auth gates.`,
      confirmation_digest: `${principal.principal_id}:${principal.incident_id}`,
      confirmation_token: `shield-release-${principal.principal_id}`,
      expected_confirmation: principal.principal_id,
      expires_at: Math.floor(Date.now() / 1000) + 60,
      ttl_seconds: 60,
    };
  }, [pendingAction]);

  async function executePendingAction() {
    if (!pendingAction) return;
    if (pendingAction.kind === 'restore_worm') {
      const { lock } = pendingAction;
      await restoreShieldWorm(
        {
          lock_id: lock.lock_id,
          target_scope: lock.scope,
          target_generation: lock.base_generation,
          reason: 'operator-approved WORM rollback from SecurityView',
        },
        csrfToken,
      );
      toast(`Restored WORM snapshot ${lock.lock_id}`, 'success');
    } else {
      const { principal } = pendingAction;
      await unquarantineShieldPrincipal(principal.principal_id, csrfToken);
      toast(`Released principal ${principal.principal_id}`, 'success');
    }
    await refreshStatus();
  }

  const pagedWorms = paginateSlice(status.active_worm_locks, wormPage, wormPageSize);
  const pagedQuarantined = paginateSlice(status.quarantined_principals, quarPage, quarPageSize);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center gap-2 text-xs text-[#595959]">
              <ShieldAlert className="h-3.5 w-3.5 text-[#b91c1c]" />
              <span>{t('shield.alerts_total')}</span>
            </div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
              {number(status.suspected_alerts_total)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center gap-2 text-xs text-[#595959]">
              <Lock className="h-3.5 w-3.5 text-[#0f766e]" />
              <span>{t('shield.active_locks')}</span>
            </div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
              {number(status.active_worm_locks.length)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center gap-2 text-xs text-[#595959]">
              <UserX className="h-3.5 w-3.5 text-[#b91c1c]" />
              <span>{t('shield.quarantined_count')}</span>
            </div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
              {number(status.quarantined_principals.length)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#0f766e]" />
            <CardTitle>{t('shield.policy_title')}</CardTitle>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-[#595959]">{t('shield.enabled')}</span>
            <Switch
              checked={policyDraft.enabled}
              onCheckedChange={(enabled) => setPolicyDraft((prev) => ({ ...prev, enabled }))}
              aria-label={t('shield.enabled')}
            />
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-6">
            <div className="flex items-center gap-2">
              <Switch
                checked={policyDraft.auto_worm_freeze}
                onCheckedChange={(auto_worm_freeze) =>
                  setPolicyDraft((prev) => ({ ...prev, auto_worm_freeze }))
                }
                aria-label={t('shield.auto_worm')}
              />
              <span className="text-xs font-medium text-[#161616]">{t('shield.auto_worm')}</span>
            </div>
            <div className="flex items-center gap-2">
              <Switch
                checked={policyDraft.auto_quarantine_principal}
                onCheckedChange={(auto_quarantine_principal) =>
                  setPolicyDraft((prev) => ({ ...prev, auto_quarantine_principal }))
                }
                aria-label={t('shield.auto_quarantine')}
              />
              <span className="text-xs font-medium text-[#161616]">
                {t('shield.auto_quarantine')}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                {t('shield.ratio_floor')}
              </label>
              <Input
                type="number"
                step="0.01"
                min="0.01"
                max="1"
                value={policyDraft.compression_ratio_floor}
                onChange={(e) =>
                  setPolicyDraft((prev) => ({
                    ...prev,
                    compression_ratio_floor: Number(e.target.value) || 0.96,
                  }))
                }
                className="font-mono-gamja"
                aria-label={t('shield.ratio_floor')}
              />
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                {t('shield.min_ops')}
              </label>
              <Input
                type="number"
                min="1"
                value={policyDraft.min_burst_ops}
                onChange={(e) =>
                  setPolicyDraft((prev) => ({
                    ...prev,
                    min_burst_ops: Math.max(1, Number(e.target.value) || 1),
                  }))
                }
                className="font-mono-gamja"
                aria-label={t('shield.min_ops')}
              />
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                {t('shield.min_bytes')}
              </label>
              <Input
                type="number"
                min="1"
                value={policyDraft.min_burst_bytes}
                onChange={(e) =>
                  setPolicyDraft((prev) => ({
                    ...prev,
                    min_burst_bytes: Math.max(1, Number(e.target.value) || 1),
                  }))
                }
                className="font-mono-gamja"
                aria-label={t('shield.min_bytes')}
              />
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                {t('shield.window_secs')}
              </label>
              <Input
                type="number"
                min="1"
                value={policyDraft.window_secs}
                onChange={(e) =>
                  setPolicyDraft((prev) => ({
                    ...prev,
                    window_secs: Math.max(1, Number(e.target.value) || 1),
                  }))
                }
                className="font-mono-gamja"
                aria-label={t('shield.window_secs')}
              />
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                {t('shield.retain_secs')}
              </label>
              <Input
                type="number"
                min="1"
                value={policyDraft.worm_retain_secs}
                onChange={(e) =>
                  setPolicyDraft((prev) => ({
                    ...prev,
                    worm_retain_secs: Math.max(1, Number(e.target.value) || 1),
                  }))
                }
                className="font-mono-gamja"
                aria-label={t('shield.retain_secs')}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label
                htmlFor="shield-exempt-principals"
                className="block text-xs font-medium text-[#595959]"
              >
                {t('shield.exempt_principals')}
              </label>
              <Input
                id="shield-exempt-principals"
                type="text"
                value={exemptPrincipalsText}
                onChange={(e) => {
                  const raw = e.target.value;
                  setExemptPrincipalsText(raw);
                  setPolicyDraft((prev) => ({
                    ...prev,
                    exempt_principals: parseExemptList(raw),
                  }));
                }}
                placeholder="svc:backup, user:importer"
                className="font-mono-gamja"
                aria-label={t('shield.exempt_principals')}
              />
              <p className="text-[11px] text-[#666666]">{t('shield.exempt_principals_hint')}</p>
            </div>
            <div className="space-y-1">
              <label
                htmlFor="shield-exempt-buckets"
                className="block text-xs font-medium text-[#595959]"
              >
                {t('shield.exempt_buckets')}
              </label>
              <Input
                id="shield-exempt-buckets"
                type="text"
                value={exemptBucketsText}
                onChange={(e) => {
                  const raw = e.target.value;
                  setExemptBucketsText(raw);
                  setPolicyDraft((prev) => ({
                    ...prev,
                    exempt_buckets: parseExemptList(raw),
                  }));
                }}
                placeholder="cold-archive, staging-tmp"
                className="font-mono-gamja"
                aria-label={t('shield.exempt_buckets')}
              />
              <p className="text-[11px] text-[#666666]">{t('shield.exempt_buckets_hint')}</p>
            </div>
          </div>

          <div className="flex justify-end">
            <Button
              variant="primary"
              size="sm"
              disabled={savingPolicy}
              onClick={() => void handleSavePolicy()}
            >
              <span>{savingPolicy ? 'Saving...' : t('shield.save_policy')}</span>
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('shield.worm_title')}</CardTitle>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Lock ID</TableHead>
                <TableHead>Scope</TableHead>
                <TableHead>Snapshot / Gen</TableHead>
                <TableHead>Principal</TableHead>
                <TableHead>Retain Until</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedWorms.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                    {t('shield.worm_empty')}
                  </TableCell>
                </TableRow>
              ) : (
                pagedWorms.rows.map((lock) => (
                  <TableRow key={lock.lock_id}>
                    <TableCell className="font-mono-gamja font-medium">{lock.lock_id}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">{lock.scope}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {lock.snapshot_id} (gen {lock.base_generation})
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs">{lock.principal_id}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {utcTimestamp(lock.retain_until_ms)}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        onClick={() => setPendingAction({ kind: 'restore_worm', lock })}
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        <span>{t('shield.restore')}</span>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={status.active_worm_locks.length}
            page={pagedWorms.window.page}
            pageSize={wormPageSize}
            onPageChange={setWormPage}
            onPageSizeChange={setWormPageSize}
            ariaLabel="WORM snapshots pagination"
          />
        </div>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('shield.quarantine_title')}</CardTitle>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Principal</TableHead>
                <TableHead>Incident</TableHead>
                <TableHead>WORM Lock</TableHead>
                <TableHead>Reason</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedQuarantined.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                    {t('shield.quarantine_empty')}
                  </TableCell>
                </TableRow>
              ) : (
                pagedQuarantined.rows.map((q) => (
                  <TableRow key={q.principal_id}>
                    <TableCell className="font-mono-gamja font-medium">{q.principal_id}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">{q.incident_id}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {q.worm_lock_id || '-'}
                    </TableCell>
                    <TableCell className="text-xs">{q.reason}</TableCell>
                    <TableCell>
                      <StatusPill state="fenced" />
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        onClick={() =>
                          setPendingAction({ kind: 'release_quarantine', principal: q })
                        }
                      >
                        <span>{t('shield.release')}</span>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={status.quarantined_principals.length}
            page={pagedQuarantined.window.page}
            pageSize={quarPageSize}
            onPageChange={setQuarPage}
            onPageSizeChange={setQuarPageSize}
            ariaLabel="Quarantined principals pagination"
          />
        </div>
      </Card>

      <GuardedAdminDialog
        open={pendingAction !== null}
        onOpenChange={(open) => {
          if (!open) setPendingAction(null);
        }}
        op={null}
        preview={guardedPreview}
        csrfToken={csrfToken}
        onConfirmOverride={executePendingAction}
      />
    </div>
  );
}
