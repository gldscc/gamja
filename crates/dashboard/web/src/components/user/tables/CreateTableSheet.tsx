import * as React from 'react';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Switch } from '@/components/ui/switch';
import { ApiError, createUserTable } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

export interface CreateTableSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  csrfToken: string;
  locale: Locale;
  onCreated: () => Promise<void>;
}

export function CreateTableSheet({
  open,
  onOpenChange,
  csrfToken,
  locale,
  onCreated,
}: CreateTableSheetProps) {
  const { toast } = useToast();
  const [newName, setNewName] = React.useState('');
  const [pkName, setPkName] = React.useState('pk');
  const [pkKind, setPkKind] = React.useState<'S' | 'N' | 'B'>('S');
  const [skName, setSkName] = React.useState('sk');
  const [skKind, setSkKind] = React.useState<'S' | 'N' | 'B'>('S');
  const [enableDense, setEnableDense] = React.useState(true);
  const [denseName, setDenseName] = React.useState('vec_idx');
  const [denseAttr, setDenseAttr] = React.useState('embedding');
  const [denseDim, setDenseDim] = React.useState('384');
  const [denseMetric, setDenseMetric] = React.useState<'cosine' | 'l2' | 'dot'>('cosine');
  const [enableSparse, setEnableSparse] = React.useState(true);
  const [sparseName, setSparseName] = React.useState('bm25_idx');
  const [sparseAttr, setSparseAttr] = React.useState('body');
  const [sparseMetric, setSparseMetric] = React.useState<'bm25' | 'splade'>('bm25');
  const [enablePayload, setEnablePayload] = React.useState(false);
  const [payloadSpecName, setPayloadSpecName] = React.useState('tenant_idx');
  const [payloadSpecAttr, setPayloadSpecAttr] = React.useState('tenant');
  const [payloadSpecType, setPayloadSpecType] = React.useState<
    'keyword' | 'integer' | 'float' | 'bool' | 'tags'
  >('keyword');
  const [enableMv, setEnableMv] = React.useState(false);
  const [mvName, setMvName] = React.useState('colbert_idx');
  const [mvAttr, setMvAttr] = React.useState('tokens');
  const [mvDim, setMvDim] = React.useState('128');
  const [busy, setBusy] = React.useState(false);

  async function handleCreateTable(e: React.FormEvent) {
    e.preventDefault();
    if (!newName.trim() || !pkName.trim() || busy) return;
    setBusy(true);
    try {
      await createUserTable(
        {
          name: newName.trim(),
          partition_key: { name: pkName.trim(), kind: pkKind },
          ...(skName.trim() ? { sort_key: { name: skName.trim(), kind: skKind } } : {}),
          read_capacity_units: 100,
          write_capacity_units: 100,
          vector_indexes: enableDense
            ? [
                {
                  name: denseName.trim() || 'vec_idx',
                  vector_attr: denseAttr.trim() || 'embedding',
                  dimension: Math.max(2, Number(denseDim) || 384),
                  metric: denseMetric,
                  quantization: 'rabitq4',
                },
              ]
            : [],
          sparse_indexes: enableSparse
            ? [
                {
                  name: sparseName.trim() || 'bm25_idx',
                  attribute: sparseAttr.trim() || 'body',
                  metric: sparseMetric,
                },
              ]
            : [],
          payload_indexes: enablePayload
            ? [
                {
                  name: payloadSpecName.trim() || 'payload_idx',
                  attribute: payloadSpecAttr.trim() || 'tenant',
                  field_type: payloadSpecType,
                },
              ]
            : [],
          multi_vector_indexes: enableMv
            ? [
                {
                  name: mvName.trim() || 'colbert_idx',
                  attribute: mvAttr.trim() || 'tokens',
                  dimensions: Math.max(2, Number(mvDim) || 128),
                  metric: 'maxsim_cosine',
                  compression: 'rabitq4',
                },
              ]
            : [],
        },
        csrfToken,
      );
      toast(`Table ${newName.trim()} created.`, 'success');
      onOpenChange(false);
      setNewName('');
      await onCreated();
    } catch (err) {
      toast(
        err instanceof ApiError ? `Create failed (${err.status}).` : 'Failed to create table.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>Create Table</SheetTitle>
          <SheetDescription>Define primary key and optional vector or sparse specs.</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleCreateTable} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">Table Name</label>
              <Input
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="docs_rag"
                className="font-mono-gamja"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 space-y-1">
                <label className="block text-xs font-medium text-[#161616]">Partition Key</label>
                <Input
                  required
                  value={pkName}
                  onChange={(e) => setPkName(e.target.value)}
                  className="font-mono-gamja"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">Type</label>
                <Select value={pkKind} onValueChange={(v) => setPkKind(v as 'S' | 'N' | 'B')}>
                  <SelectTrigger aria-label="PK type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="S">String (S)</SelectItem>
                    <SelectItem value="N">Number (N)</SelectItem>
                    <SelectItem value="B">Binary (B)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 space-y-1">
                <label className="block text-xs font-medium text-[#161616]">
                  Sort Key (Optional)
                </label>
                <Input
                  value={skName}
                  onChange={(e) => setSkName(e.target.value)}
                  className="font-mono-gamja"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">Type</label>
                <Select value={skKind} onValueChange={(v) => setSkKind(v as 'S' | 'N' | 'B')}>
                  <SelectTrigger aria-label="SK type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="S">String (S)</SelectItem>
                    <SelectItem value="N">Number (N)</SelectItem>
                    <SelectItem value="B">Binary (B)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="space-y-2 rounded-lg border border-[#e7e7e7] p-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#161616]">Dense Vector (RaBitQ4)</span>
                <Switch checked={enableDense} onCheckedChange={setEnableDense} />
              </div>
              {enableDense && (
                <div className="grid grid-cols-2 gap-2">
                  <Input
                    value={denseName}
                    onChange={(e) => setDenseName(e.target.value)}
                    placeholder="Index name"
                    className="font-mono-gamja text-xs"
                  />
                  <Input
                    value={denseAttr}
                    onChange={(e) => setDenseAttr(e.target.value)}
                    placeholder="Attribute"
                    className="font-mono-gamja text-xs"
                  />
                  <Input
                    type="number"
                    min={2}
                    value={denseDim}
                    onChange={(e) => setDenseDim(e.target.value)}
                    placeholder="Dimensions"
                    className="font-mono-gamja text-xs tabular-nums"
                  />
                  <Select
                    value={denseMetric}
                    onValueChange={(v) => setDenseMetric(v as 'cosine' | 'l2' | 'dot')}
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
              )}
            </div>

            <div className="space-y-2 rounded-lg border border-[#e7e7e7] p-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#161616]">
                  Sparse Index (BM25 / SPLADE)
                </span>
                <Switch checked={enableSparse} onCheckedChange={setEnableSparse} />
              </div>
              {enableSparse && (
                <div className="grid grid-cols-3 gap-2">
                  <Input
                    value={sparseName}
                    onChange={(e) => setSparseName(e.target.value)}
                    placeholder="Name"
                    className="font-mono-gamja text-xs"
                  />
                  <Input
                    value={sparseAttr}
                    onChange={(e) => setSparseAttr(e.target.value)}
                    placeholder="Attr"
                    className="font-mono-gamja text-xs"
                  />
                  <Select
                    value={sparseMetric}
                    onValueChange={(v) => setSparseMetric(v as 'bm25' | 'splade')}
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
              )}
            </div>

            <div className="space-y-2 rounded-lg border border-[#e7e7e7] p-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#161616]">Payload Filter Index</span>
                <Switch checked={enablePayload} onCheckedChange={setEnablePayload} />
              </div>
              {enablePayload && (
                <div className="grid grid-cols-3 gap-2">
                  <Input
                    value={payloadSpecName}
                    onChange={(e) => setPayloadSpecName(e.target.value)}
                    placeholder="Name"
                    className="font-mono-gamja text-xs"
                  />
                  <Input
                    value={payloadSpecAttr}
                    onChange={(e) => setPayloadSpecAttr(e.target.value)}
                    placeholder="Attr"
                    className="font-mono-gamja text-xs"
                  />
                  <Select
                    value={payloadSpecType}
                    onValueChange={(v) =>
                      setPayloadSpecType(v as 'keyword' | 'integer' | 'float' | 'bool' | 'tags')
                    }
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
              )}
            </div>

            <div className="space-y-2 rounded-lg border border-[#e7e7e7] p-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#161616]">ColBERT Multi-Vector (MV)</span>
                <Switch checked={enableMv} onCheckedChange={setEnableMv} />
              </div>
              {enableMv && (
                <div className="grid grid-cols-3 gap-2">
                  <Input
                    value={mvName}
                    onChange={(e) => setMvName(e.target.value)}
                    placeholder="Name"
                    className="font-mono-gamja text-xs"
                  />
                  <Input
                    value={mvAttr}
                    onChange={(e) => setMvAttr(e.target.value)}
                    placeholder="Attr"
                    className="font-mono-gamja text-xs"
                  />
                  <Input
                    type="number"
                    min={2}
                    value={mvDim}
                    onChange={(e) => setMvDim(e.target.value)}
                    placeholder="Dims"
                    className="font-mono-gamja text-xs tabular-nums"
                  />
                </div>
              )}
            </div>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" disabled={busy || !newName.trim()}>
              {busy ? 'Creating...' : t('user.create', undefined, locale)}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
