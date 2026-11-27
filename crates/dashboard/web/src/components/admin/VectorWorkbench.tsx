import * as React from 'react';
import { Play } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError, hybridSearchTable, multiVecSearchTable } from '@/lib/api';
import { number } from '@/lib/format';
import type {
  HybridSearchResponse,
  MultiVecSearchResponse,
  PayloadFilter,
  QueryPlanInfo,
  TableOverviewView,
} from '@/lib/types';

type WorkbenchPresetMode =
  | 'dense_rabitq4'
  | 'bm25_rrf'
  | 'payload_prefilter'
  | 'colbert_maxsim';

type PayloadOpKind = 'none' | 'eq' | 'range' | 'booleq' | 'tag';

function formatKeyScalar(scalar: unknown): string {
  if (scalar == null || typeof scalar !== 'object') return scalar == null ? '' : String(scalar);
  const obj = scalar as Record<string, unknown>;
  if ('String' in obj) return String(obj.String);
  if ('Number' in obj) return String(obj.Number);
  if ('Binary' in obj) return `0x${Array.isArray(obj.Binary) ? obj.Binary.length : 0}B`;
  return JSON.stringify(obj);
}

function formatTableKey(key: Record<string, unknown> | undefined): string {
  if (!key) return '-';
  const pk = formatKeyScalar(key.pk ?? key.partition_key);
  const sk = key.sk ?? key.sort_key;
  return sk != null ? `${pk} · ${formatKeyScalar(sk)}` : pk || '-';
}

function formatAttrSummary(val: unknown): string {
  if (val == null || typeof val !== 'object') return String(val ?? '-');
  const obj = val as Record<string, unknown>;
  if ('S' in obj) return String(obj.S);
  if ('N' in obj) return String(obj.N);
  if ('Bool' in obj) return String(obj.Bool);
  if ('Ss' in obj && Array.isArray(obj.Ss)) return `[${obj.Ss.slice(0, 4).join(', ')}]`;
  if ('V' in obj && Array.isArray(obj.V)) return `[vec(${obj.V.length})]`;
  if ('SV' in obj && Array.isArray(obj.SV)) return `[sparse(${obj.SV.length})]`;
  if ('MV' in obj && Array.isArray(obj.MV)) return `[mv(${obj.MV.length})]`;
  return JSON.stringify(obj);
}

function formatItemPreview(item: Record<string, unknown> | null | undefined): string {
  if (!item) return '-';
  const entries = Object.entries(item)
    .filter(([, v]) => !(v && typeof v === 'object' && ('V' in v || 'MV' in v)))
    .slice(0, 4)
    .map(([k, v]) => `${k}=${formatAttrSummary(v)}`);
  return entries.length > 0 ? entries.join(' · ') : '-';
}

function parseVectorInput(raw: string): number[] {
  return raw
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isFinite(n));
}

function buildPayloadFilter(
  attr: string,
  op: PayloadOpKind,
  val: string,
  maxVal: string,
): PayloadFilter | null {
  if (!attr || op === 'none') return null;
  if (op === 'eq') {
    const asNum = Number(val);
    return {
      Eq: {
        attribute: attr,
        value: val.trim() !== '' && Number.isFinite(asNum) ? asNum : val.trim(),
      },
    };
  }
  if (op === 'booleq') {
    return { BoolEq: { attribute: attr, value: val.trim().toLowerCase() === 'true' } };
  }
  if (op === 'range') {
    const min = val.trim() === '' ? null : Number(val);
    const max = maxVal.trim() === '' ? null : Number(maxVal);
    return {
      Range: {
        attribute: attr,
        min: min !== null && Number.isFinite(min) ? min : null,
        max: max !== null && Number.isFinite(max) ? max : null,
      },
    };
  }
  const tags = val
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return { TagContainsAny: { attribute: attr, tags } };
}

function PlanBanner({ plan }: { plan: QueryPlanInfo }) {
  const bps = Number(plan.selectivity_bps);
  const selPct = Number.isFinite(bps) ? `${(bps / 100).toFixed(2)}% (${number(bps)} bps)` : '-';
  return (
    <div className="grid grid-cols-1 gap-2 rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 text-xs sm:grid-cols-3">
      <div>
        <div className="text-[#595959]">Execution Plan</div>
        <div className="mt-0.5 font-mono-gamja font-semibold text-[#161616]">
          {plan.execution_path}
        </div>
      </div>
      <div>
        <div className="text-[#595959]">Estimated Candidates</div>
        <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-[#161616]">
          {number(plan.estimated_candidates)}
        </div>
      </div>
      <div>
        <div className="text-[#595959]">Selectivity</div>
        <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-[#161616]">
          {selPct}
        </div>
      </div>
    </div>
  );
}

export function VectorWorkbench({
  tables,
  selectedTableName,
  csrfToken,
}: {
  tables: TableOverviewView[];
  selectedTableName?: string;
  csrfToken: string;
}) {
  const [mode, setMode] = React.useState<WorkbenchPresetMode>('dense_rabitq4');
  const [tableName, setTableName] = React.useState<string>(
    selectedTableName || tables[0]?.name || '',
  );
  const [denseIndex, setDenseIndex] = React.useState<string>('');
  const [sparseIndex, setSparseIndex] = React.useState<string>('');
  const [multiVecIndex, setMultiVecIndex] = React.useState<string>('');
  const [denseVecRaw, setDenseVecRaw] = React.useState<string>('0.1, 0.2, 0.3, 0.4');
  const [textQuery, setTextQuery] = React.useState<string>('nvme latency');
  const [multiVecRaw, setMultiVecRaw] = React.useState<string>('[[0.1, 0.2], [0.3, 0.4]]');
  const [payloadAttr, setPayloadAttr] = React.useState<string>('');
  const [payloadOp, setPayloadOp] = React.useState<PayloadOpKind>('none');
  const [payloadVal, setPayloadVal] = React.useState<string>('');
  const [payloadMax, setPayloadMax] = React.useState<string>('');
  const [topK, setTopK] = React.useState<string>('10');
  const [explain, setExplain] = React.useState<boolean>(true);
  const [busy, setBusy] = React.useState<boolean>(false);
  const [error, setError] = React.useState<string>('');
  const [result, setResult] = React.useState<
    HybridSearchResponse | MultiVecSearchResponse | null
  >(null);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);

  React.useEffect(() => {
    if (!tables.some((t) => t.name === tableName)) {
      setTableName(selectedTableName || tables[0]?.name || '');
    }
  }, [tables, tableName, selectedTableName]);

  const activeTable = React.useMemo(
    () => tables.find((t) => t.name === tableName) ?? tables[0] ?? null,
    [tables, tableName],
  );

  React.useEffect(() => {
    if (!activeTable) return;
    setDenseIndex((prev) =>
      activeTable.vector_indexes.some((v) => v.name === prev)
        ? prev
        : activeTable.vector_indexes[0]?.name ?? '',
    );
    setSparseIndex((prev) =>
      activeTable.sparse_indexes.some((s) => s.name === prev)
        ? prev
        : activeTable.sparse_indexes[0]?.name ?? '',
    );
    setMultiVecIndex((prev) =>
      activeTable.multi_vector_indexes.some((mv) => mv.name === prev)
        ? prev
        : activeTable.multi_vector_indexes[0]?.name ?? '',
    );
    setPayloadAttr((prev) =>
      activeTable.payload_indexes.some((p) => p.attribute === prev)
        ? prev
        : activeTable.payload_indexes[0]?.attribute ?? '',
    );
  }, [activeTable]);

  React.useEffect(() => {
    if (mode === 'payload_prefilter' && payloadOp === 'none') {
      setPayloadOp('eq');
    }
  }, [mode, payloadOp]);

  async function handleRun(e: React.FormEvent) {
    e.preventDefault();
    if (!activeTable) return;
    setBusy(true);
    setError('');
    setPage(1);
    const parsedTopK = Math.min(1024, Math.max(1, Number(topK) || 10));
    const filter = buildPayloadFilter(payloadAttr, payloadOp, payloadVal, payloadMax);

    try {
      if (mode === 'colbert_maxsim') {
        const parsedMulti = JSON.parse(multiVecRaw) as number[][];
        if (!Array.isArray(parsedMulti) || parsedMulti.length === 0) {
          throw new Error('Multi-vector query must be a non-empty JSON array of vectors');
        }
        const resp = await multiVecSearchTable(
          activeTable.name,
          {
            index_name: multiVecIndex,
            query_vectors: parsedMulti,
            payload_filter: filter,
            top_k: parsedTopK,
            explain,
            include_item: true,
          },
          csrfToken,
        );
        setResult(resp);
      } else {
        const vec = parseVectorInput(denseVecRaw);
        const useDense = mode !== 'bm25_rrf' || vec.length > 0;
        const useSparse = mode === 'bm25_rrf';
        const resp = await hybridSearchTable(
          activeTable.name,
          {
            dense_index: useDense && denseIndex ? denseIndex : null,
            dense_vector: useDense && vec.length > 0 ? vec : null,
            sparse_index: useSparse && sparseIndex ? sparseIndex : null,
            text_query: useSparse && textQuery.trim() ? textQuery.trim() : null,
            fusion: useSparse ? { Rrf: { k: 60 } } : null,
            payload_filter: filter,
            top_k: parsedTopK,
            explain,
            include_item: true,
          },
          csrfToken,
        );
        setResult(resp);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`Query failed (${err.status})`);
      } else if (err instanceof Error) {
        setError(err.message);
      } else {
        setError('Query failed');
      }
    } finally {
      setBusy(false);
    }
  }

  const hits = result?.items ?? [];
  const pagedHits = paginateSlice(hits, page, pageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle>Hybrid Vector Query Workbench</CardTitle>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 text-xs text-[#595959]">
            <span>Explain</span>
            <Switch checked={explain} onCheckedChange={setExplain} aria-label="Explain plan" />
          </div>
          <Select
            value={mode}
            onValueChange={(v) => setMode(v as WorkbenchPresetMode)}
          >
            <SelectTrigger size="sm" className="w-[210px]" aria-label="Vector query mode">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="dense_rabitq4">Dense RaBitQ4</SelectItem>
              <SelectItem value="bm25_rrf">BM25 RRF</SelectItem>
              <SelectItem value="payload_prefilter">Payload PreFilterExact</SelectItem>
              <SelectItem value="colbert_maxsim">ColBERT MaxSim</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        <form onSubmit={handleRun} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">Table</label>
              <Select
                value={activeTable?.name ?? ''}
                onValueChange={setTableName}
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
                  value={multiVecIndex}
                  onValueChange={setMultiVecIndex}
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
                  value={denseIndex}
                  onValueChange={setDenseIndex}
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
                value={topK}
                onChange={(e) => setTopK(e.target.value)}
                className="font-mono-gamja tabular-nums"
              />
            </div>

            <div className="flex items-end">
              <Button
                type="submit"
                variant="primary"
                className="w-full"
                disabled={!activeTable || busy}
              >
                <Play className="h-3.5 w-3.5" />
                <span>{busy ? 'Running...' : 'Run Search'}</span>
              </Button>
            </div>
          </div>

          {mode === 'colbert_maxsim' ? (
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                Query Token Vectors (JSON)
              </label>
              <Input
                value={multiVecRaw}
                onChange={(e) => setMultiVecRaw(e.target.value)}
                placeholder="[[0.1, 0.2], [0.3, 0.4]]"
                className="font-mono-gamja"
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="space-y-1 md:col-span-2">
                <label className="block text-xs font-medium text-[#595959]">Dense Vector</label>
                <Input
                  value={denseVecRaw}
                  onChange={(e) => setDenseVecRaw(e.target.value)}
                  placeholder="0.1, 0.2, 0.3, 0.4"
                  className="font-mono-gamja"
                />
              </div>

              {mode === 'bm25_rrf' ? (
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#595959]">
                    Sparse / BM25 Text ({sparseIndex || 'none'})
                  </label>
                  <Input
                    value={textQuery}
                    onChange={(e) => setTextQuery(e.target.value)}
                    placeholder="nvme latency"
                  />
                </div>
              ) : (
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#595959]">Payload Attribute</label>
                  <Select
                    value={payloadAttr}
                    onValueChange={setPayloadAttr}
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

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">Payload Filter</label>
              <Select value={payloadOp} onValueChange={(v) => setPayloadOp(v as PayloadOpKind)}>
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

            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">
                {payloadOp === 'range' ? 'Min Value' : 'Filter Value'}
              </label>
              <Input
                value={payloadVal}
                onChange={(e) => setPayloadVal(e.target.value)}
                placeholder="acme / 100 / true"
                disabled={payloadOp === 'none'}
              />
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#595959]">Max Value</label>
              <Input
                value={payloadMax}
                onChange={(e) => setPayloadMax(e.target.value)}
                placeholder="500"
                disabled={payloadOp !== 'range'}
              />
            </div>
          </div>
        </form>

        {error && (
          <div className="rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
            {error}
          </div>
        )}

        {result?.plan && <PlanBanner plan={result.plan} />}

        <div className="overflow-hidden rounded-lg border border-[#e7e7e7]">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>#</TableHead>
                <TableHead>Key</TableHead>
                <TableHead>Score</TableHead>
                <TableHead>Dense Rank</TableHead>
                <TableHead>Sparse Rank</TableHead>
                <TableHead>Attributes</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedHits.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                    {result ? 'No matching items returned.' : 'Select a table and run a query to inspect execution plan and scored hits.'}
                  </TableCell>
                </TableRow>
              ) : (
                pagedHits.rows.map((hit, idx) => (
                  <TableRow key={`${pagedHits.window.start + idx}`}>
                    <TableCell className="font-mono-gamja tabular-nums">
                      #{pagedHits.window.start + idx + 1}
                    </TableCell>
                    <TableCell className="font-mono-gamja">{formatTableKey(hit.key)}</TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {Number.isFinite(hit.score) ? hit.score.toFixed(4) : '-'}
                    </TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {hit.dense_rank != null ? `#${number(hit.dense_rank)}` : '-'}
                    </TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {hit.sparse_rank != null ? `#${number(hit.sparse_rank)}` : '-'}
                    </TableCell>
                    <TableCell className="max-w-xs truncate font-mono-gamja text-xs text-[#595959]">
                      {formatItemPreview(hit.item)}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={hits.length}
            page={pagedHits.window.page}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            ariaLabel="Vector search results pagination"
          />
        </div>
      </CardContent>
    </Card>
  );
}
