import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import type { BranchRequestOptions, TableOverviewView } from '@/lib/types';
import type { VectorMode } from './tableUtils';
import { useVectorHybridWorkbench } from './useVectorHybridWorkbench';
import { VectorQueryForm } from './VectorQueryForm';
import { VectorResultsPanel, VectorSdkSnippets } from './VectorResultsPanel';

export interface VectorHybridWorkbenchProps {
  activeTable: TableOverviewView;
  tableEndpoint: string;
  csrfToken: string;
  branchRequestOptions?: BranchRequestOptions;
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
          <CardTitle>Vector & Hybrid Workbench</CardTitle>
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 text-xs text-[#595959]">
              <span>Explain</span>
              <Switch
                checked={state.explain}
                onCheckedChange={state.setExplain}
                aria-label="Explain plan"
              />
            </div>
            <Select
              value={state.vecMode}
              onValueChange={(v) => state.setVecMode(v as VectorMode)}
            >
              <SelectTrigger size="sm" className="w-[190px]" aria-label="Vector query mode">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="dense_rabitq4">Dense RaBitQ4</SelectItem>
                <SelectItem value="bm25_rrf">Hybrid BM25 + RRF</SelectItem>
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

      <VectorSdkSnippets activeTable={activeTable} tableEndpoint={tableEndpoint} />
    </div>
  );
}
