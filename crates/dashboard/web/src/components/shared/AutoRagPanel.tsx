import * as React from 'react';
import { Database, Plus, RotateCcw, Sparkles, Trash2 } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ApiError,
  deleteAdminAutoRag,
  deleteUserAutoRag,
  listAdminAutoRag,
  listUserAutoRag,
  replayAdminAutoRagDlq,
  replayUserAutoRagDlq,
  upsertAdminAutoRag,
  upsertUserAutoRag,
} from '@/lib/api';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AutoRagStatusReply, CreateAutoRagPolicyRequest, Locale } from '@/lib/types';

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
  const { toast } = useToast();
  const [items, setItems] = React.useState<AutoRagStatusReply[]>([]);
  const [modeFilter, setModeFilter] = React.useState<'all' | 'bm25' | 'hybrid'>('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const [busy, setBusy] = React.useState(false);

  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [policyId, setPolicyId] = React.useState('');
  const [sourceBucket, setSourceBucket] = React.useState(defaultBucket ?? '');
  const [prefixFilter, setPrefixFilter] = React.useState('');
  const [targetTable, setTargetTable] = React.useState('');
  const [ragMode, setRagMode] = React.useState<'bm25' | 'hybrid'>('bm25');
  const [chunkTokens, setChunkTokens] = React.useState('512');
  const [chunkOverlap, setChunkOverlap] = React.useState('64');
  const [embedUrl, setEmbedUrl] = React.useState('');
  const [embedModel, setEmbedModel] = React.useState('');
  const [embedDims, setEmbedDims] = React.useState('1536');
  const [embedKey, setEmbedKey] = React.useState('');
  const [allowLoopback, setAllowLoopback] = React.useState(false);
  const [enabled, setEnabled] = React.useState(true);

  const loadPolicies = React.useCallback(async () => {
    try {
      const bucketArg = defaultBucket ?? undefined;
      const list =
        scope === 'admin'
          ? await Promise.resolve(listAdminAutoRag(bucketArg))
          : await Promise.resolve(listUserAutoRag(bucketArg));
      setItems(Array.isArray(list) ? list : []);
    } catch {
      setItems([]);
    }
  }, [scope, defaultBucket]);

  React.useEffect(() => {
    void loadPolicies();
  }, [loadPolicies, refreshSignal]);

  const openNewSheet = React.useCallback(() => {
    const baseBucket = defaultBucket ?? availableBuckets[0] ?? '';
    const cleanBucket = baseBucket.replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
    setPolicyId(cleanBucket ? `rag-${cleanBucket}` : 'docs-rag');
    setSourceBucket(baseBucket);
    setPrefixFilter('');
    setTargetTable(cleanBucket ? `${cleanBucket.replace(/-/g, '_')}_rag` : 'rag_chunks');
    setRagMode('bm25');
    setChunkTokens('512');
    setChunkOverlap('64');
    setEmbedUrl('');
    setEmbedModel('');
    setEmbedDims('1536');
    setEmbedKey('');
    setAllowLoopback(false);
    setEnabled(true);
    setSheetOpen(true);
  }, [defaultBucket, availableBuckets]);

  const filtered = React.useMemo(
    () =>
      items.filter((item) => {
        if (defaultBucket && item.policy.source_bucket !== defaultBucket) return false;
        const isHybrid = Boolean(item.policy.dense_embed);
        if (modeFilter === 'bm25') return !isHybrid;
        if (modeFilter === 'hybrid') return isHybrid;
        return true;
      }),
    [items, defaultBucket, modeFilter],
  );
  const paged = paginateSlice(filtered, page, pageSize);

  async function handleSave(event: React.FormEvent) {
    event.preventDefault();
    if (!policyId.trim() || !sourceBucket.trim() || !targetTable.trim() || busy) return;
    setBusy(true);
    try {
      const payload: CreateAutoRagPolicyRequest = {
        policy_id: policyId.trim(),
        source_bucket: sourceBucket.trim(),
        prefix_filter: prefixFilter.trim(),
        target_table: targetTable.trim(),
        chunk_tokens: Math.max(16, Number(chunkTokens) || 512),
        chunk_overlap: Math.max(0, Number(chunkOverlap) || 0),
        sparse_bm25: true,
        enabled,
        ...(ragMode === 'hybrid'
          ? {
              dense_embed: {
                endpoint_url: embedUrl.trim(),
                model: embedModel.trim(),
                dimensions: Math.max(1, Number(embedDims) || 1536),
                ...(embedKey.trim() ? { api_key: embedKey.trim() } : {}),
                allow_local_loopback: allowLoopback,
              },
            }
          : { dense_embed: null }),
      };
      if (scope === 'admin') {
        await upsertAdminAutoRag(payload, csrfToken);
      } else {
        await upsertUserAutoRag(payload, csrfToken);
      }
      toast(`Saved Auto-RAG policy ${payload.policy_id}`, 'success');
      setSheetOpen(false);
      await loadPolicies();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        toast('Access denied for bucket or target table.', 'error');
      } else {
        toast(
          err instanceof ApiError
            ? `Auto-RAG policy save failed (${err.status})`
            : 'Auto-RAG policy save failed',
          'error',
        );
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(id: string) {
    if (busy) return;
    setBusy(true);
    try {
      if (scope === 'admin') {
        await deleteAdminAutoRag(id, csrfToken);
      } else {
        await deleteUserAutoRag(id, csrfToken);
      }
      toast(`Deleted Auto-RAG policy ${id}`, 'success');
      await loadPolicies();
    } catch (err) {
      toast(
        err instanceof ApiError && err.status === 403
          ? 'Access denied for Auto-RAG policy delete.'
          : 'Failed to delete Auto-RAG policy.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleReplay(id: string) {
    if (busy) return;
    setBusy(true);
    try {
      const res =
        scope === 'admin'
          ? await replayAdminAutoRagDlq(id, csrfToken)
          : await replayUserAutoRagDlq(id, csrfToken);
      toast(`Replayed ${res.recovered} DLQ item(s) for ${id}`, 'success');
      await loadPolicies();
    } catch (err) {
      toast(
        err instanceof ApiError ? `DLQ replay failed (${err.status})` : 'DLQ replay failed',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-[#595959]" />
            <span>{t('autorag.title', undefined, locale)}</span>
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={modeFilter}
              onValueChange={(v) => {
                setModeFilter(v as 'all' | 'bm25' | 'hybrid');
                setPage(1);
              }}
            >
              <SelectTrigger size="sm" className="w-[170px]" aria-label="Auto-RAG mode filter">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Modes</SelectItem>
                <SelectItem value="bm25">{t('autorag.mode_bm25', undefined, locale)}</SelectItem>
                <SelectItem value="hybrid">{t('autorag.mode_hybrid', undefined, locale)}</SelectItem>
              </SelectContent>
            </Select>
            <Button size="sm" variant="primary" onClick={openNewSheet}>
              <Plus className="h-3.5 w-3.5" />
              <span>{t('autorag.new_policy', undefined, locale)}</span>
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('autorag.policy_id', undefined, locale)}</TableHead>
              <TableHead>{t('autorag.bucket', undefined, locale)}</TableHead>
              <TableHead>{t('autorag.table', undefined, locale)}</TableHead>
              <TableHead>{t('autorag.mode', undefined, locale)}</TableHead>
              <TableHead>{t('autorag.indexed', undefined, locale)}</TableHead>
              <TableHead>{t('autorag.cache_hits', undefined, locale)}</TableHead>
              <TableHead>{t('autorag.dlq', undefined, locale)}</TableHead>
              <TableHead className="text-right">Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={8} className="py-6 text-center text-xs text-[#666666]">
                  {t('autorag.empty', undefined, locale)}
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((item) => {
                const { policy, stats, dlq_entries } = item;
                const isHybrid = Boolean(policy.dense_embed);
                const dlqTotal = Math.max(stats.dlq_count, dlq_entries.length);
                return (
                  <TableRow key={policy.policy_id}>
                    <TableCell>
                      <div className="font-mono-gamja text-xs font-semibold text-[#161616]">
                        {policy.policy_id}
                      </div>
                      {policy.prefix_filter && (
                        <div className="font-mono-gamja text-[11px] text-[#595959]">
                          prefix: {policy.prefix_filter}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs text-[#161616]">
                      {policy.source_bucket}
                    </TableCell>
                    <TableCell>
                      <div className="inline-flex items-center gap-1 font-mono-gamja text-xs text-[#161616]">
                        <Database className="h-3 w-3 text-[#595959]" />
                        <span>{policy.target_table}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <StatusPill
                        state={isHybrid ? 'active' : 'enabled'}
                        label={
                          isHybrid
                            ? t('autorag.mode_hybrid', undefined, locale)
                            : t('autorag.mode_bm25', undefined, locale)
                        }
                      />
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {number(stats.indexed_objects)} obj / {number(stats.indexed_chunks)} chunks
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums text-[#595959]">
                      {number(stats.skipped_unchanged_chunks)} cached
                    </TableCell>
                    <TableCell>
                      <div className="inline-flex items-center gap-1.5">
                        <StatusPill
                          state={dlqTotal > 0 ? 'failed' : 'enabled'}
                          label={`${dlqTotal} DLQ`}
                        />
                        {dlqTotal > 0 && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => void handleReplay(policy.policy_id)}
                            disabled={busy}
                            aria-label={`${t('autorag.replay', undefined, locale)} ${policy.policy_id}`}
                          >
                            <RotateCcw className="h-3 w-3" />
                            <span>{t('autorag.replay', undefined, locale)}</span>
                          </Button>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        size="sm"
                        variant="ghost"
                        className="text-[#595959] hover:text-[#991b1b]"
                        onClick={() => void handleDelete(policy.policy_id)}
                        disabled={busy}
                        aria-label={`${t('autorag.delete', undefined, locale)} ${policy.policy_id}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>{t('autorag.delete', undefined, locale)}</span>
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="Auto-RAG pagination"
        />
      </Card>

      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>{t('autorag.sheet_title', undefined, locale)}</SheetTitle>
            <SheetDescription>{t('autorag.sheet_desc', undefined, locale)}</SheetDescription>
          </SheetHeader>
          <form onSubmit={handleSave} className="flex flex-1 flex-col overflow-hidden">
            <SheetBody className="space-y-3.5">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">
                  {t('autorag.policy_id', undefined, locale)}
                </label>
                <Input
                  required
                  value={policyId}
                  onChange={(e) => setPolicyId(e.target.value)}
                  placeholder="docs-bm25"
                  className="font-mono-gamja text-xs"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#161616]">
                    {t('autorag.bucket', undefined, locale)}
                  </label>
                  <Input
                    required
                    value={sourceBucket}
                    onChange={(e) => setSourceBucket(e.target.value)}
                    placeholder="knowledge-base"
                    className="font-mono-gamja text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#161616]">
                    {t('autorag.prefix', undefined, locale)}
                  </label>
                  <Input
                    value={prefixFilter}
                    onChange={(e) => setPrefixFilter(e.target.value)}
                    placeholder="docs/"
                    className="font-mono-gamja text-xs"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">
                  {t('autorag.table', undefined, locale)}
                </label>
                <Input
                  required
                  value={targetTable}
                  onChange={(e) => setTargetTable(e.target.value)}
                  placeholder="rag_chunks"
                  className="font-mono-gamja text-xs"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">
                  {t('autorag.mode', undefined, locale)}
                </label>
                <Select
                  value={ragMode}
                  onValueChange={(v) => setRagMode(v === 'hybrid' ? 'hybrid' : 'bm25')}
                >
                  <SelectTrigger aria-label={t('autorag.mode', undefined, locale)}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="bm25">{t('autorag.mode_bm25', undefined, locale)}</SelectItem>
                    <SelectItem value="hybrid">
                      {t('autorag.mode_hybrid', undefined, locale)}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#161616]">
                    {t('autorag.chunk_tokens', undefined, locale)}
                  </label>
                  <Input
                    type="number"
                    min={16}
                    max={4096}
                    value={chunkTokens}
                    onChange={(e) => setChunkTokens(e.target.value)}
                    className="font-mono-gamja text-xs tabular-nums"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#161616]">
                    {t('autorag.overlap', undefined, locale)}
                  </label>
                  <Input
                    type="number"
                    min={0}
                    max={4095}
                    value={chunkOverlap}
                    onChange={(e) => setChunkOverlap(e.target.value)}
                    className="font-mono-gamja text-xs tabular-nums"
                  />
                </div>
              </div>

              {ragMode === 'hybrid' && (
                <div className="space-y-3 rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3">
                  <div className="space-y-1">
                    <label className="block text-xs font-medium text-[#161616]">
                      {t('autorag.embed_url', undefined, locale)}
                    </label>
                    <Input
                      required
                      value={embedUrl}
                      onChange={(e) => setEmbedUrl(e.target.value)}
                      placeholder="https://api.example.com/v1/embeddings"
                      className="font-mono-gamja text-xs"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="space-y-1">
                      <label className="block text-xs font-medium text-[#161616]">
                        {t('autorag.embed_model', undefined, locale)}
                      </label>
                      <Input
                        required
                        value={embedModel}
                        onChange={(e) => setEmbedModel(e.target.value)}
                        placeholder="text-embedding-3-small"
                        className="font-mono-gamja text-xs"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="block text-xs font-medium text-[#161616]">
                        {t('autorag.embed_dims', undefined, locale)}
                      </label>
                      <Input
                        type="number"
                        min={1}
                        max={16384}
                        value={embedDims}
                        onChange={(e) => setEmbedDims(e.target.value)}
                        className="font-mono-gamja text-xs tabular-nums"
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <label className="block text-xs font-medium text-[#161616]">
                      {t('autorag.embed_key', undefined, locale)}
                    </label>
                    <Input
                      type="password"
                      value={embedKey}
                      onChange={(e) => setEmbedKey(e.target.value)}
                      placeholder="sk-..."
                      autoComplete="off"
                      className="font-mono-gamja text-xs"
                    />
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-[#595959]">Allow local loopback</span>
                    <Switch
                      checked={allowLoopback}
                      onCheckedChange={setAllowLoopback}
                      aria-label="Allow local loopback"
                    />
                  </div>
                </div>
              )}

              <div className="flex items-center justify-between pt-1">
                <span className="text-xs font-medium text-[#161616]">
                  {t('autorag.enabled', undefined, locale)}
                </span>
                <Switch
                  checked={enabled}
                  onCheckedChange={setEnabled}
                  aria-label={t('autorag.enabled', undefined, locale)}
                />
              </div>
            </SheetBody>
            <SheetFooter>
              <Button type="button" variant="ghost" onClick={() => setSheetOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {t('autorag.save', undefined, locale)}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>
    </>
  );
}
