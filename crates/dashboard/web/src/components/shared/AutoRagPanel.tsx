import * as React from 'react';
import { Plus, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { t } from '@/lib/i18n';
import type { AutoRagPolicy, Locale } from '@/lib/types';
import { AutoRagPolicySheet } from './auto-rag/AutoRagPolicySheet';
import { AutoRagPolicyTable } from './auto-rag/AutoRagPolicyTable';
import {
  buildAutoRagPolicyPayload,
  createAutoRagFormFromPolicy,
  createInitialAutoRagForm,
  evaluateAutoRagSubmitGuard,
  filterAutoRagPolicies,
  findAutoRagPolicyById,
  getAutoRagCatalogStatus,
  suggestUniqueAutoRagPolicyId,
  type AutoRagFormState,
  type AutoRagModeFilter,
  type AutoRagSheetMode,
} from './auto-rag/autoRagForm';
import { useAutoRagPolicies } from './auto-rag/useAutoRagPolicies';

export interface AutoRagPanelProps {
  scope: 'user' | 'admin';
  csrfToken: string;
  locale?: Locale;
  defaultBucket?: string | null;
  availableBuckets?: readonly string[];
  refreshSignal?: number;
}

export function AutoRagPanel({
  scope,
  csrfToken,
  locale = 'en',
  defaultBucket = null,
  availableBuckets = [],
  refreshSignal = 0,
}: AutoRagPanelProps) {
  const { policies, busy, savePolicy, deletePolicy, replayDlq } = useAutoRagPolicies({
    scope,
    csrfToken,
    defaultBucket,
    refreshSignal,
  });

  const [modeFilter, setModeFilter] = React.useState<AutoRagModeFilter>('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [sheetMode, setSheetMode] = React.useState<AutoRagSheetMode>('create');
  const [editingSnapshot, setEditingSnapshot] = React.useState<AutoRagPolicy | null>(null);
  const [unverifiedAck, setUnverifiedAck] = React.useState<{
    policyId: string;
    updatedAt: number | null;
  } | null>(null);
  const [form, setForm] = React.useState<AutoRagFormState>(() =>
    createInitialAutoRagForm(defaultBucket, availableBuckets),
  );

  const catalogStatus = getAutoRagCatalogStatus(policies);

  const patchForm = React.useCallback((patch: Partial<AutoRagFormState>) => {
    if (patch.policyId !== undefined) {
      setUnverifiedAck(null);
    }
    setForm((prev) => ({ ...prev, ...patch }));
  }, []);

  const openNewSheet = React.useCallback(() => {
    setSheetMode('create');
    setEditingSnapshot(null);
    setUnverifiedAck(null);
    setForm(createInitialAutoRagForm(defaultBucket, availableBuckets));
    setSheetOpen(true);
  }, [defaultBucket, availableBuckets]);

  const openEditSheet = React.useCallback((policy: AutoRagPolicy) => {
    setSheetMode('update');
    setEditingSnapshot(policy);
    setUnverifiedAck(null);
    setForm(createAutoRagFormFromPolicy(policy));
    setSheetOpen(true);
  }, []);

  const handleSheetOpenChange = React.useCallback((open: boolean) => {
    setSheetOpen(open);
    if (!open) {
      setUnverifiedAck(null);
    }
  }, []);

  const collidingPolicy = React.useMemo(
    () => (sheetMode === 'create' ? findAutoRagPolicyById(policies.data, form.policyId) : null),
    [sheetMode, policies.data, form.policyId],
  );

  const existingPolicy = React.useMemo(() => {
    if (sheetMode !== 'update' || !editingSnapshot) return null;
    return findAutoRagPolicyById(policies.data, editingSnapshot.policy_id) ?? editingSnapshot;
  }, [sheetMode, editingSnapshot, policies.data]);

  const suggestedPolicyId = React.useMemo(
    () => suggestUniqueAutoRagPolicyId(form.policyId, policies.data),
    [form.policyId, policies.data],
  );

  const trimmedPolicyId = form.policyId.trim();
  const allowUnverifiedSave =
    sheetMode === 'create' &&
    collidingPolicy === null &&
    catalogStatus !== 'ready' &&
    trimmedPolicyId.length > 0 &&
    unverifiedAck !== null &&
    unverifiedAck.policyId === trimmedPolicyId &&
    unverifiedAck.updatedAt === policies.updatedAt;

  const handleAllowUnverifiedSaveChange = React.useCallback(
    (allow: boolean) => {
      setUnverifiedAck(
        allow && trimmedPolicyId
          ? { policyId: trimmedPolicyId, updatedAt: policies.updatedAt }
          : null,
      );
    },
    [trimmedPolicyId, policies.updatedAt],
  );

  const handleUseSuggestedId = React.useCallback(() => {
    setUnverifiedAck(null);
    setForm((prev) => ({ ...prev, policyId: suggestedPolicyId }));
  }, [suggestedPolicyId]);

  const filtered = React.useMemo(
    () => filterAutoRagPolicies(policies.data ?? [], defaultBucket, modeFilter),
    [policies.data, defaultBucket, modeFilter],
  );

  const submitGuard = evaluateAutoRagSubmitGuard({
    mode: sheetMode,
    form,
    existingPolicy,
    collidingPolicy,
    catalogStatus,
    allowUnverifiedSave,
    busy,
  });

  async function handleSave(event: React.FormEvent) {
    event.preventDefault();
    if (!submitGuard.canSubmit) {
      return;
    }
    const ok = await savePolicy(
      buildAutoRagPolicyPayload(form, sheetMode === 'update' ? existingPolicy : null),
    );
    if (ok && policies.scope.isCurrent()) {
      setUnverifiedAck(null);
      setSheetOpen(false);
    }
  }

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-muted" />
            <span>{t('autorag.title', undefined, locale)}</span>
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={modeFilter}
              onValueChange={(v) => {
                setModeFilter(v as AutoRagModeFilter);
                setPage(1);
              }}
            >
              <SelectTrigger
                size="sm"
                className="w-[170px]"
                aria-label={t('autorag.mode_filter', undefined, locale)}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('autorag.all_modes', undefined, locale)}</SelectItem>
                <SelectItem value="bm25">{t('autorag.mode_bm25', undefined, locale)}</SelectItem>
                <SelectItem value="hybrid">
                  {t('autorag.mode_hybrid', undefined, locale)}
                </SelectItem>
              </SelectContent>
            </Select>
            <Button size="sm" variant="primary" onClick={openNewSheet} icon={Plus}>
              {t('autorag.new_policy', undefined, locale)}
            </Button>
          </div>
        </CardHeader>

        <AutoRagPolicyTable
          resource={policies}
          items={filtered}
          locale={locale}
          busy={busy || policies.status !== 'ready' || policies.refreshing}
          page={page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          onEdit={openEditSheet}
          onReplay={(id) => void replayDlq(id)}
          onDelete={(id) => void deletePolicy(id)}
        />
      </Card>

      <AutoRagPolicySheet
        open={sheetOpen}
        onOpenChange={handleSheetOpenChange}
        mode={sheetMode}
        form={form}
        onPatch={patchForm}
        existingPolicy={existingPolicy}
        collidingPolicy={collidingPolicy}
        suggestedPolicyId={suggestedPolicyId}
        catalogStatus={catalogStatus}
        onRetryCatalog={() => void policies.reload()}
        onUseSuggestedId={handleUseSuggestedId}
        onLoadExistingPolicy={openEditSheet}
        allowUnverifiedSave={allowUnverifiedSave}
        onAllowUnverifiedSaveChange={handleAllowUnverifiedSaveChange}
        locale={locale}
        busy={busy}
        onSubmit={(event) => void handleSave(event)}
      />
    </>
  );
}
