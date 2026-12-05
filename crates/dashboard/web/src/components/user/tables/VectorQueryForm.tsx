import * as React from 'react';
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
import type { PayloadOpKind, VectorMode } from './tableUtils';

export interface VectorQueryFormProps {
  activeTable: TableOverviewView;
  vecMode: VectorMode;
  denseIndex: string;
  onDenseIndexChange: (val: string) => void;
  sparseIndex: string;
  mvIndex: string;
  onMvIndexChange: (val: string) => void;
  denseVecRaw: string;
  onDenseVecRawChange: (val: string) => void;
  textQuery: string;
  onTextQueryChange: (val: string) => void;
  mvRaw: string;
  onMvRawChange: (val: string) => void;
  payloadAttr: string;
  onPayloadAttrChange: (val: string) => void;
  payloadOp: PayloadOpKind;
  onPayloadOpChange: (val: PayloadOpKind) => void;
  payloadVal: string;
  onPayloadValChange: (val: string) => void;
  payloadMax: string;
  onPayloadMaxChange: (val: string) => void;
  topK: string;
  onTopKChange: (val: string) => void;
  vecBusy: boolean;
  onSubmit: (e: React.FormEvent) => void;
}

export function VectorQueryForm({
  activeTable,
  vecMode,
  denseIndex,
  onDenseIndexChange,
  sparseIndex,
  mvIndex,
  onMvIndexChange,
  denseVecRaw,
  onDenseVecRawChange,
  textQuery,
  onTextQueryChange,
  mvRaw,
  onMvRawChange,
  payloadAttr,
  onPayloadAttrChange,
  payloadOp,
  onPayloadOpChange,
  payloadVal,
  onPayloadValChange,
  payloadMax,
  onPayloadMaxChange,
  topK,
  onTopKChange,
  vecBusy,
  onSubmit,
}: VectorQueryFormProps) {
  return (
    <form onSubmit={onSubmit} className="space-y-3">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">
            {vecMode === 'colbert_maxsim' ? 'Multi-Vector Index' : 'Dense Index'}
          </label>
          {vecMode === 'colbert_maxsim' ? (
            <Select
              value={mvIndex}
              onValueChange={onMvIndexChange}
              disabled={activeTable.multi_vector_indexes.length === 0}
            >
              <SelectTrigger aria-label="Multi-vector index">
                <SelectValue placeholder="None" />
              </SelectTrigger>
              <SelectContent>
                {activeTable.multi_vector_indexes.map((mv) => (
                  <SelectItem key={mv.name} value={mv.name}>
                    {mv.name} ({mv.dimensions}d)
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : (
            <Select
              value={denseIndex}
              onValueChange={onDenseIndexChange}
              disabled={activeTable.vector_indexes.length === 0}
            >
              <SelectTrigger aria-label="Dense index">
                <SelectValue placeholder="None" />
              </SelectTrigger>
              <SelectContent>
                {activeTable.vector_indexes.map((vec) => (
                  <SelectItem key={vec.name} value={vec.name}>
                    {vec.name} ({vec.dimension}d)
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">Top K</label>
          <Input
            type="number"
            min={1}
            max={1024}
            value={topK}
            onChange={(e) => onTopKChange(e.target.value)}
            className="font-mono-gamja tabular-nums"
          />
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">Payload Filter</label>
          <Select value={payloadOp} onValueChange={(v) => onPayloadOpChange(v as PayloadOpKind)}>
            <SelectTrigger aria-label="Payload filter operator">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="none">No filter</SelectItem>
              <SelectItem value="eq">Eq</SelectItem>
              <SelectItem value="range">Range</SelectItem>
              <SelectItem value="booleq">BoolEq</SelectItem>
              <SelectItem value="tag">TagContainsAny</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="flex items-end">
          <Button type="submit" variant="primary" className="w-full" disabled={vecBusy}>
            <Play className="h-3.5 w-3.5" />
            <span>{vecBusy ? 'Running...' : 'Run Search'}</span>
          </Button>
        </div>
      </div>

      {vecMode === 'colbert_maxsim' ? (
        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">
            Query Token Vectors (JSON)
          </label>
          <Input
            value={mvRaw}
            onChange={(e) => onMvRawChange(e.target.value)}
            className="font-mono-gamja"
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1 md:col-span-2">
            <label className="block text-xs font-medium text-[#595959]">Dense Vector</label>
            <Input
              value={denseVecRaw}
              onChange={(e) => onDenseVecRawChange(e.target.value)}
              className="font-mono-gamja"
            />
          </div>
          {vecMode === 'bm25_rrf' ? (
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                Sparse / BM25 ({sparseIndex || 'none'})
              </label>
              <Input value={textQuery} onChange={(e) => onTextQueryChange(e.target.value)} />
            </div>
          ) : (
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">Payload Attribute</label>
              <Input
                value={payloadAttr}
                onChange={(e) => onPayloadAttrChange(e.target.value)}
                placeholder="tenant"
                className="font-mono-gamja"
              />
            </div>
          )}
        </div>
      )}

      {payloadOp !== 'none' && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <Input
            value={payloadAttr}
            onChange={(e) => onPayloadAttrChange(e.target.value)}
            placeholder="Payload attribute"
            className="font-mono-gamja text-xs"
          />
          <Input
            value={payloadVal}
            onChange={(e) => onPayloadValChange(e.target.value)}
            placeholder={payloadOp === 'range' ? 'Min value' : 'Value'}
            className="text-xs"
          />
          <Input
            value={payloadMax}
            onChange={(e) => onPayloadMaxChange(e.target.value)}
            placeholder="Max value"
            disabled={payloadOp !== 'range'}
            className="text-xs"
          />
        </div>
      )}
    </form>
  );
}
