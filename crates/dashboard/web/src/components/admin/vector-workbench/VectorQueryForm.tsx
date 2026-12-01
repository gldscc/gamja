import { Play } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import type { TableOverviewView } from '@/lib/types';
import { PayloadFilterFields } from './PayloadFilterFields';
import type { VectorWorkbenchState } from './useVectorWorkbenchState';

export interface VectorQueryFormProps {
  tables: TableOverviewView[];
  state: VectorWorkbenchState;
}

export function VectorQueryForm({ tables, state }: VectorQueryFormProps) {
  const { activeTable, mode } = state;

  return (
    <form onSubmit={(event) => void state.handleRun(event)} className="space-y-3">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">Table</label>
          <Select
            value={activeTable?.name ?? ''}
            onValueChange={state.setTableName}
            disabled={tables.length === 0}
          >
            <SelectTrigger aria-label="Target table">
              <SelectValue placeholder="Select table" />
            </SelectTrigger>
            <SelectContent>
              {tables.map((tbl) => (
                <SelectItem key={tbl.name} value={tbl.name}>
                  {tbl.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {mode === 'colbert_maxsim' ? (
          <div className="space-y-1">
            <label className="block text-xs font-medium text-[#595959]">Multi-Vector Index</label>
            <Select
              value={state.multiVecIndex}
              onValueChange={state.setMultiVecIndex}
              disabled={!activeTable || activeTable.multi_vector_indexes.length === 0}
            >
              <SelectTrigger aria-label="Multi-vector index">
                <SelectValue placeholder="None" />
              </SelectTrigger>
              <SelectContent>
                {(activeTable?.multi_vector_indexes ?? []).map((mv) => (
                  <SelectItem key={mv.name} value={mv.name}>
                    {mv.name} ({mv.dimensions}d)
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        ) : (
          <div className="space-y-1">
            <label className="block text-xs font-medium text-[#595959]">Dense Index</label>
            <Select
              value={state.denseIndex}
              onValueChange={state.setDenseIndex}
              disabled={!activeTable || activeTable.vector_indexes.length === 0}
            >
              <SelectTrigger aria-label="Dense index">
                <SelectValue placeholder="None" />
              </SelectTrigger>
              <SelectContent>
                {(activeTable?.vector_indexes ?? []).map((vec) => (
                  <SelectItem key={vec.name} value={vec.name}>
                    {vec.name} ({vec.dimension}d · {vec.quantization})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}

        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">Top K</label>
          <Input
            type="number"
            min={1}
            max={1024}
            value={state.topK}
            onChange={(e) => state.setTopK(e.target.value)}
            className="font-mono-gamja tabular-nums"
          />
        </div>

        <div className="flex items-end">
          <Button
            type="submit"
            variant="primary"
            className="w-full"
            disabled={!activeTable || state.busy}
          >
            <Play className="h-3.5 w-3.5" />
            <span>{state.busy ? 'Running...' : 'Run Search'}</span>
          </Button>
        </div>
      </div>

      {mode === 'colbert_maxsim' ? (
        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">
            Query Token Vectors (JSON)
          </label>
          <Input
            value={state.multiVecRaw}
            onChange={(e) => state.setMultiVecRaw(e.target.value)}
            placeholder="[[0.1, 0.2], [0.3, 0.4]]"
            className="font-mono-gamja"
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1 md:col-span-2">
            <label className="block text-xs font-medium text-[#595959]">Dense Vector</label>
            <Input
              value={state.denseVecRaw}
              onChange={(e) => state.setDenseVecRaw(e.target.value)}
              placeholder="0.1, 0.2, 0.3, 0.4"
              className="font-mono-gamja"
            />
          </div>

          {mode === 'bm25_rrf' ? (
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                Sparse / BM25 Text ({state.sparseIndex || 'none'})
              </label>
              <Input
                value={state.textQuery}
                onChange={(e) => state.setTextQuery(e.target.value)}
                placeholder="nvme latency"
              />
            </div>
          ) : (
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">Payload Attribute</label>
              <Select
                value={state.payloadAttr}
                onValueChange={state.setPayloadAttr}
                disabled={!activeTable || activeTable.payload_indexes.length === 0}
              >
                <SelectTrigger aria-label="Payload attribute">
                  <SelectValue placeholder="None" />
                </SelectTrigger>
                <SelectContent>
                  {(activeTable?.payload_indexes ?? []).map((p) => (
                    <SelectItem key={p.attribute} value={p.attribute}>
                      {p.attribute} ({p.field_type})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
        </div>
      )}

      <PayloadFilterFields
        payloadOp={state.payloadOp}
        onChangeOp={state.setPayloadOp}
        payloadVal={state.payloadVal}
        onChangeVal={state.setPayloadVal}
        payloadMax={state.payloadMax}
        onChangeMax={state.setPayloadMax}
      />
    </form>
  );
}
