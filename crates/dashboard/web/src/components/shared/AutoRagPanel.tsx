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
import type { Locale } from '@/lib/types';
import { AutoRagPolicySheet } from './auto-rag/AutoRagPolicySheet';
import { AutoRagPolicyTable } from './auto-rag/AutoRagPolicyTable';
import {
  buildAutoRagPolicyPayload,
  createInitialAutoRagForm,
  filterAutoRagPolicies,
  type AutoRagFormState,
  type AutoRagModeFilter,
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
  const [form, setForm] = React.useState<AutoRagFormState>(() =>
    createInitialAutoRagForm(defaultBucket, availableBuckets),
  );

  const patchForm = React.useCallback((patch: Partial<AutoRagFormState>) => {
    setForm((prev) => ({ ...prev, ...patch }));
  }, []);

  const openNewSheet = React.useCallback(() => {
    setForm(createInitialAutoRagForm(defaultBucket, availableBuckets));
    setSheetOpen(true);
  }, [defaultBucket, availableBuckets]);

  const filtered = React.useMemo(
    () => filterAutoRagPolicies(policies.data ?? [], defaultBucket, modeFilter),
    [policies.data, defaultBucket, modeFilter],
  );

  async function handleSave(event: React.FormEvent) {
    event.preventDefault();
    if (!form.policyId.trim() || !form.sourceBucket.trim() || !form.targetTable.trim() || busy) {
      return;
    }
    const ok = await savePolicy(buildAutoRagPolicyPayload(form));
    if (ok && policies.scope.isCurrent()) setSheetOpen(false);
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
          onReplay={(id) => void replayDlq(id)}
          onDelete={(id) => void deletePolicy(id)}
        />
      </Card>

      <AutoRagPolicySheet
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        form={form}
        onPatch={patchForm}
        locale={locale}
        busy={busy}
        onSubmit={(event) => void handleSave(event)}
      />
    </>
  );
}
