import type * as React from 'react';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import type {
  CreateTableFormController,
  DenseMetric,
  PayloadFieldType,
  SparseMetric,
} from './useCreateTableForm';
import { t } from '@/lib/i18n';

interface IndexToggleSectionProps {
  title: string;
  enabled: boolean;
  onEnabledChange: (enabled: boolean) => void;
  children: React.ReactNode;
}

function IndexToggleSection({
  title,
  enabled,
  onEnabledChange,
  children,
}: IndexToggleSectionProps) {
  return (
    <div className="space-y-2 rounded-lg border border-line p-3">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-ink">{title}</span>
        <Switch checked={enabled} onCheckedChange={onEnabledChange} />
      </div>
      {enabled && children}
    </div>
  );
}

export interface TableIndexSectionsProps {
  form: CreateTableFormController;
}

export function TableIndexSections({ form }: TableIndexSectionsProps) {
  return (
    <>
      <IndexToggleSection
        title={t('tables.idx_dense')}
        enabled={form.enableDense}
        onEnabledChange={form.setEnableDense}
      >
        <div className="grid grid-cols-2 gap-2">
          <Input
            value={form.denseName}
            onChange={(e) => form.setDenseName(e.target.value)}
            placeholder={t('tables.idx_name')}
            className="font-code text-xs"
          />
          <Input
            value={form.denseAttr}
            onChange={(e) => form.setDenseAttr(e.target.value)}
            placeholder={t('tables.idx_attribute')}
            className="font-code text-xs"
          />
          <Input
            type="number"
            min={2}
            value={form.denseDim}
            onChange={(e) => form.setDenseDim(e.target.value)}
            placeholder={t('tables.idx_dimensions')}
            className="font-code text-xs tabular-nums"
          />
          <Select
            value={form.denseMetric}
            onValueChange={(v) => form.setDenseMetric(v as DenseMetric)}
          >
            <SelectTrigger aria-label={t('tables.dense_metric_aria')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="cosine">{t('tables.metric_cosine')}</SelectItem>
              <SelectItem value="l2">L2</SelectItem>
              <SelectItem value="dot">{t('tables.metric_dot')}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </IndexToggleSection>

      <IndexToggleSection
        title={t('tables.idx_sparse')}
        enabled={form.enableSparse}
        onEnabledChange={form.setEnableSparse}
      >
        <div className="grid grid-cols-3 gap-2">
          <Input
            value={form.sparseName}
            onChange={(e) => form.setSparseName(e.target.value)}
            placeholder={t('user.col_name')}
            className="font-code text-xs"
          />
          <Input
            value={form.sparseAttr}
            onChange={(e) => form.setSparseAttr(e.target.value)}
            placeholder={t('tables.idx_attr')}
            className="font-code text-xs"
          />
          <Select
            value={form.sparseMetric}
            onValueChange={(v) => form.setSparseMetric(v as SparseMetric)}
          >
            <SelectTrigger aria-label={t('tables.sparse_metric_aria')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="bm25">BM25</SelectItem>
              <SelectItem value="splade">SPLADE</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </IndexToggleSection>

      <IndexToggleSection
        title={t('tables.idx_payload')}
        enabled={form.enablePayload}
        onEnabledChange={form.setEnablePayload}
      >
        <div className="grid grid-cols-3 gap-2">
          <Input
            value={form.payloadSpecName}
            onChange={(e) => form.setPayloadSpecName(e.target.value)}
            placeholder={t('user.col_name')}
            className="font-code text-xs"
          />
          <Input
            value={form.payloadSpecAttr}
            onChange={(e) => form.setPayloadSpecAttr(e.target.value)}
            placeholder={t('tables.idx_attr')}
            className="font-code text-xs"
          />
          <Select
            value={form.payloadSpecType}
            onValueChange={(v) => form.setPayloadSpecType(v as PayloadFieldType)}
          >
            <SelectTrigger aria-label={t('tables.payload_type_aria')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="keyword">{t('tables.ptype_keyword')}</SelectItem>
              <SelectItem value="integer">{t('tables.ptype_integer')}</SelectItem>
              <SelectItem value="float">{t('tables.ptype_float')}</SelectItem>
              <SelectItem value="bool">{t('tables.ptype_bool')}</SelectItem>
              <SelectItem value="tags">{t('tables.ptype_tags')}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </IndexToggleSection>

      <IndexToggleSection
        title={t('tables.idx_mv')}
        enabled={form.enableMv}
        onEnabledChange={form.setEnableMv}
      >
        <div className="grid grid-cols-3 gap-2">
          <Input
            value={form.mvName}
            onChange={(e) => form.setMvName(e.target.value)}
            placeholder={t('user.col_name')}
            className="font-code text-xs"
          />
          <Input
            value={form.mvAttr}
            onChange={(e) => form.setMvAttr(e.target.value)}
            placeholder={t('tables.idx_attr')}
            className="font-code text-xs"
          />
          <Input
            type="number"
            min={2}
            value={form.mvDim}
            onChange={(e) => form.setMvDim(e.target.value)}
            placeholder={t('tables.idx_dims')}
            className="font-code text-xs tabular-nums"
          />
        </div>
      </IndexToggleSection>
    </>
  );
}
