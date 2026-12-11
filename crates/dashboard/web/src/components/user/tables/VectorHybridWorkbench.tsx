import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import type { TableOverviewView } from '@/lib/types';
import type { VectorMode } from './tableUtils';
import { useVectorHybridWorkbench } from './useVectorHybridWorkbench';
import { VectorQueryForm } from './VectorQueryForm';
import { VectorResultsPanel, VectorSdkSnippets } from './VectorResultsPanel';
import { t } from '@/lib/i18n';

export interface VectorHybridWorkbenchProps {
  activeTable: TableOverviewView;
  tableEndpoint: string;
  csrfToken: string;
  branchRequestOptions: ValidatedBranchOptions;
}

export function VectorHybridWorkbench({
  activeTable,
  tableEndpoint,
  csrfToken,
  branchRequestOptions,
}: VectorHybridWorkbenchProps) {
  const state = useVectorHybridWorkbench({ activeTable, csrfToken, branchRequestOptions });

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>{t('tables.workbench')}</CardTitle>
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 text-xs text-muted">
              <span>{t('tables.explain')}</span>
              <Switch
                checked={state.explain}
                onCheckedChange={state.setExplain}
                aria-label={t('tables.explain_aria')}
              />
            </div>
            <Select value={state.vecMode} onValueChange={(v) => state.setVecMode(v as VectorMode)}>
              <SelectTrigger size="sm" className="w-[190px]" aria-label={t('tables.vec_mode_aria')}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="dense_rabitq4">{t('tables.mode_dense')}</SelectItem>
                <SelectItem value="bm25_rrf">{t('tables.mode_hybrid')}</SelectItem>
                <SelectItem value="colbert_maxsim">ColBERT MaxSim</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          <VectorQueryForm
            activeTable={activeTable}
            vecMode={state.vecMode}
            denseIndex={state.denseIndex}
            onDenseIndexChange={state.setDenseIndex}
            sparseIndex={state.sparseIndex}
            mvIndex={state.mvIndex}
            onMvIndexChange={state.setMvIndex}
            denseVecRaw={state.denseVecRaw}
            onDenseVecRawChange={state.setDenseVecRaw}
            textQuery={state.textQuery}
            onTextQueryChange={state.setTextQuery}
            mvRaw={state.mvRaw}
            onMvRawChange={state.setMvRaw}
            payloadAttr={state.payloadAttr}
            onPayloadAttrChange={state.setPayloadAttr}
            payloadOp={state.payloadOp}
            onPayloadOpChange={state.setPayloadOp}
            payloadVal={state.payloadVal}
            onPayloadValChange={state.setPayloadVal}
            payloadMax={state.payloadMax}
            onPayloadMaxChange={state.setPayloadMax}
            topK={state.topK}
            onTopKChange={state.setTopK}
            vecBusy={state.vecBusy}
            disabled={branchRequestOptions === null}
            onSubmit={state.handleRunVector}
          />

          <VectorResultsPanel
            vecError={state.vecError}
            vecResult={state.vecResult}
            vecPage={state.vecPage}
            onVecPageChange={state.setVecPage}
            vecPageSize={state.vecPageSize}
            onVecPageSizeChange={state.setVecPageSize}
          />
        </CardContent>
      </Card>

      <VectorSdkSnippets
        activeTable={activeTable}
        tableEndpoint={tableEndpoint}
        denseIndex={state.denseIndex}
      />
    </div>
  );
}
