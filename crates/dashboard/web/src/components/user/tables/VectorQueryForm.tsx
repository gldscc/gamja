import * as React from 'react';
import { Play } from 'lucide-react';
import { PayloadFilterFields } from '@/components/shared/PayloadFilterFields';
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
import { t } from '@/lib/i18n';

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
  disabled: boolean;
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
  disabled,
  onSubmit,
}: VectorQueryFormProps) {
  return (
    <form onSubmit={onSubmit} className="space-y-3">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <div className="space-y-1">
          <label className="block text-xs font-medium text-muted">
            {vecMode === 'colbert_maxsim' ? t('tables.mv_index') : t('tables.dense_index')}
          </label>
          {vecMode === 'colbert_maxsim' ? (
            <Select
              value={mvIndex}
              onValueChange={onMvIndexChange}
              disabled={activeTable.multi_vector_indexes.length === 0}
            >
              <SelectTrigger aria-label={t('tables.mv_index_aria')}>
                <SelectValue placeholder={t('detail.none')} />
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
              <SelectTrigger aria-label={t('tables.dense_index_aria')}>
                <SelectValue placeholder={t('detail.none')} />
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
          <label className="block text-xs font-medium text-muted">{t('tables.top_k')}</label>
          <Input
            type="number"
            min={1}
            max={1024}
            value={topK}
            onChange={(e) => onTopKChange(e.target.value)}
            className="font-code tabular-nums"
          />
        </div>

        <div className="flex items-end">
          <Button
            type="submit"
            variant="primary"
            className="w-full"
            icon={Play}
            loading={vecBusy}
            disabled={disabled}
          >
            {t('tables.run_search')}
          </Button>
        </div>
      </div>

      {vecMode === 'colbert_maxsim' ? (
        <div className="space-y-1">
          <label className="block text-xs font-medium text-muted">
            {t('tables.mv_query_label')}
          </label>
          <Input
            value={mvRaw}
            onChange={(e) => onMvRawChange(e.target.value)}
            className="font-code"
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1 md:col-span-2 md:only:col-span-3">
            <label className="block text-xs font-medium text-muted">{t('tables.dense_vector')}</label>
            <Input
              value={denseVecRaw}
              onChange={(e) => onDenseVecRawChange(e.target.value)}
              className="font-code"
            />
          </div>
          {vecMode === 'bm25_rrf' && (
            <div className="space-y-1">
              <label className="block text-xs font-medium text-muted">
                {t('tables.sparse_bm25', { index: sparseIndex || t('tables.none_lower') })}
              </label>
              <Input value={textQuery} onChange={(e) => onTextQueryChange(e.target.value)} />
            </div>
          )}
        </div>
      )}

      <PayloadFilterFields
        payloadOp={payloadOp}
        onChangeOp={onPayloadOpChange}
        payloadVal={payloadVal}
        onChangeVal={onPayloadValChange}
        payloadMax={payloadMax}
        onChangeMax={onPayloadMaxChange}
        hideInactiveFields
        valuePlaceholder={t('tables.value')}
        minValuePlaceholder={t('tables.min_value')}
        maxValuePlaceholder={t('tables.max_value')}
        attributeControl={
          <div className="space-y-1">
            <label className="block text-xs font-medium text-muted">
              {t('tables.payload_attribute')}
            </label>
            <Input
              value={payloadAttr}
              onChange={(e) => onPayloadAttrChange(e.target.value)}
              placeholder={t('tables.payload_attribute_ph')}
              aria-label={t('tables.payload_attribute_ph')}
              className="font-code"
            />
          </div>
        }
      />
    </form>
  );
}
