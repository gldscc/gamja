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
    <div className="space-y-2 rounded-lg border border-[#e7e7e7] p-3">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-[#161616]">{title}</span>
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
        title="Dense Vector (RaBitQ4)"
        enabled={form.enableDense}
        onEnabledChange={form.setEnableDense}
      >
        <div className="grid grid-cols-2 gap-2">
          <Input
            value={form.denseName}
            onChange={(e) => form.setDenseName(e.target.value)}
            placeholder="Index name"
            className="font-mono-gamja text-xs"
          />
          <Input
            value={form.denseAttr}
            onChange={(e) => form.setDenseAttr(e.target.value)}
            placeholder="Attribute"
            className="font-mono-gamja text-xs"
          />
          <Input
            type="number"
            min={2}
            value={form.denseDim}
            onChange={(e) => form.setDenseDim(e.target.value)}
            placeholder="Dimensions"
            className="font-mono-gamja text-xs tabular-nums"
          />
          <Select
            value={form.denseMetric}
            onValueChange={(v) => form.setDenseMetric(v as DenseMetric)}
          >
            <SelectTrigger aria-label="Dense metric">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="cosine">Cosine</SelectItem>
              <SelectItem value="l2">L2</SelectItem>
              <SelectItem value="dot">Dot</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </IndexToggleSection>

      <IndexToggleSection
        title="Sparse Index (BM25 / SPLADE)"
        enabled={form.enableSparse}
        onEnabledChange={form.setEnableSparse}
      >
        <div className="grid grid-cols-3 gap-2">
          <Input
            value={form.sparseName}
            onChange={(e) => form.setSparseName(e.target.value)}
            placeholder="Name"
            className="font-mono-gamja text-xs"
          />
          <Input
            value={form.sparseAttr}
            onChange={(e) => form.setSparseAttr(e.target.value)}
            placeholder="Attr"
            className="font-mono-gamja text-xs"
          />
          <Select
            value={form.sparseMetric}
            onValueChange={(v) => form.setSparseMetric(v as SparseMetric)}
          >
            <SelectTrigger aria-label="Sparse metric">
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
        title="Payload Filter Index"
        enabled={form.enablePayload}
        onEnabledChange={form.setEnablePayload}
      >
        <div className="grid grid-cols-3 gap-2">
          <Input
            value={form.payloadSpecName}
            onChange={(e) => form.setPayloadSpecName(e.target.value)}
            placeholder="Name"
            className="font-mono-gamja text-xs"
          />
          <Input
            value={form.payloadSpecAttr}
            onChange={(e) => form.setPayloadSpecAttr(e.target.value)}
            placeholder="Attr"
            className="font-mono-gamja text-xs"
          />
          <Select
            value={form.payloadSpecType}
            onValueChange={(v) => form.setPayloadSpecType(v as PayloadFieldType)}
          >
            <SelectTrigger aria-label="Payload type">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="keyword">Keyword</SelectItem>
              <SelectItem value="integer">Integer</SelectItem>
              <SelectItem value="float">Float</SelectItem>
              <SelectItem value="bool">Bool</SelectItem>
              <SelectItem value="tags">Tags</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </IndexToggleSection>

      <IndexToggleSection
        title="ColBERT Multi-Vector (MV)"
        enabled={form.enableMv}
        onEnabledChange={form.setEnableMv}
      >
        <div className="grid grid-cols-3 gap-2">
          <Input
            value={form.mvName}
            onChange={(e) => form.setMvName(e.target.value)}
            placeholder="Name"
            className="font-mono-gamja text-xs"
          />
          <Input
            value={form.mvAttr}
            onChange={(e) => form.setMvAttr(e.target.value)}
            placeholder="Attr"
            className="font-mono-gamja text-xs"
          />
          <Input
            type="number"
            min={2}
            value={form.mvDim}
            onChange={(e) => form.setMvDim(e.target.value)}
            placeholder="Dims"
            className="font-mono-gamja text-xs tabular-nums"
          />
        </div>
      </IndexToggleSection>
    </>
  );
}
