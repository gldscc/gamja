import * as React from 'react';
import { Copy, Play } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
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
import { ApiError, userHybridSearchTable, userMultiVecSearchTable } from '@/lib/api';
import { number } from '@/lib/format';
import type {
  BranchRequestOptions,
  HybridSearchResponse,
  MultiVecSearchResponse,
  QueryPlanInfo,
  TableOverviewView,
} from '@/lib/types';
import {
  buildPayloadFilter,
  formatTableKey,
  parseVectorInput,
  type PayloadOpKind,
  type VectorMode,
} from './tableUtils';

export interface VectorHybridWorkbenchProps {
  activeTable: TableOverviewView;
  tableEndpoint: string;
  csrfToken: string;
  branchRequestOptions?: BranchRequestOptions;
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

export function VectorHybridWorkbench({
  activeTable,
  tableEndpoint,
  csrfToken,
  branchRequestOptions,
}: VectorHybridWorkbenchProps) {
  const { toast } = useToast();
  const [vecMode, setVecMode] = React.useState<VectorMode>('dense_rabitq4');
  const [denseIndex, setDenseIndex] = React.useState(activeTable.vector_indexes[0]?.name ?? '');
  const [sparseIndex, setSparseIndex] = React.useState(activeTable.sparse_indexes[0]?.name ?? '');
  const [mvIndex, setMvIndex] = React.useState(activeTable.multi_vector_indexes[0]?.name ?? '');
  const [denseVecRaw, setDenseVecRaw] = React.useState('0.1, 0.2, 0.3, 0.4');
  const [textQuery, setTextQuery] = React.useState('nvme latency');
  const [mvRaw, setMvRaw] = React.useState('[[0.1, 0.2], [0.3, 0.4]]');
  const [payloadAttr, setPayloadAttr] = React.useState(
    activeTable.payload_indexes[0]?.attribute ?? '',
  );
  const [payloadOp, setPayloadOp] = React.useState<PayloadOpKind>('none');
  const [payloadVal, setPayloadVal] = React.useState('');
  const [payloadMax, setPayloadMax] = React.useState('');
  const [topK, setTopK] = React.useState('10');
  const [explain, setExplain] = React.useState(true);
  const [vecBusy, setVecBusy] = React.useState(false);
  const [vecError, setVecError] = React.useState('');
  const [vecResult, setVecResult] = React.useState<
    HybridSearchResponse | MultiVecSearchResponse | null
  >(null);
  const [vecPage, setVecPage] = React.useState(1);
  const [vecPageSize, setVecPageSize] = React.useState(5);

  React.useEffect(() => {
    setDenseIndex(activeTable.vector_indexes[0]?.name ?? '');
    setSparseIndex(activeTable.sparse_indexes[0]?.name ?? '');
    setMvIndex(activeTable.multi_vector_indexes[0]?.name ?? '');
    setPayloadAttr(activeTable.payload_indexes[0]?.attribute ?? '');
    setVecResult(null);
    setVecError('');
  }, [activeTable]);

  async function handleRunVector(e: React.FormEvent) {
    e.preventDefault();
    setVecBusy(true);
    setVecError('');
    setVecPage(1);
    const parsedTopK = Math.min(1024, Math.max(1, Number(topK) || 10));
    const filterObj = buildPayloadFilter(payloadAttr, payloadOp, payloadVal, payloadMax);

    try {
      if (vecMode === 'colbert_maxsim') {
        const parsedMulti = JSON.parse(mvRaw) as number[][];
        if (!Array.isArray(parsedMulti) || parsedMulti.length === 0) {
          throw new Error('Multi-vector query must be a non-empty JSON array.');
        }
        const resp = await userMultiVecSearchTable(
          activeTable.name,
          {
            index_name: mvIndex,
            query_vectors: parsedMulti,
            payload_filter: filterObj,
            top_k: parsedTopK,
            explain,
            include_item: true,
          },
          csrfToken,
          branchRequestOptions,
        );
        setVecResult(resp);
      } else {
        const vec = parseVectorInput(denseVecRaw);
        const useDense = vecMode !== 'bm25_rrf' || vec.length > 0;
        const useSparse = vecMode === 'bm25_rrf';
        const resp = await userHybridSearchTable(
          activeTable.name,
          {
            dense_index: useDense && denseIndex ? denseIndex : null,
            dense_vector: useDense && vec.length > 0 ? vec : null,
            sparse_index: useSparse && sparseIndex ? sparseIndex : null,
            text_query: useSparse && textQuery.trim() ? textQuery.trim() : null,
            fusion: useSparse ? { Rrf: { k: 60 } } : null,
            payload_filter: filterObj,
            top_k: parsedTopK,
            explain,
            include_item: true,
          },
          csrfToken,
          branchRequestOptions,
        );
        setVecResult(resp);
      }
    } catch (err) {
      setVecError(
        err instanceof ApiError
          ? `Search failed (${err.status})`
          : err instanceof Error
            ? err.message
            : 'Search failed',
      );
    } finally {
      setVecBusy(false);
    }
  }

  const vecHits = vecResult?.items ?? [];
  const pagedVecHits = paginateSlice(vecHits, vecPage, vecPageSize);
  const endpointUrl = tableEndpoint || 'https://table.gamja.local:8000';

  const boto3Snippet = `import boto3
ddb = boto3.client("dynamodb", endpoint_url="${endpointUrl}", region_name="us-east-1")
ddb.put_item(TableName="${activeTable.name}", Item={"${activeTable.partition_key.name}": {"S": "doc#1"}})
res = ddb.get_item(TableName="${activeTable.name}", Key={"${activeTable.partition_key.name}": {"S": "doc#1"}})`;

  const ragSnippet = `from gamja_rag import GamjaClient
client = GamjaClient("${endpointUrl}")
hits = client.hybrid_search("${activeTable.name}", dense_vector=[0.1, 0.2, 0.3], text_query="nvme latency", top_k=10, explain=True)`;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>Vector & Hybrid Workbench</CardTitle>
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 text-xs text-[#595959]">
              <span>Explain</span>
              <Switch checked={explain} onCheckedChange={setExplain} aria-label="Explain plan" />
            </div>
            <Select value={vecMode} onValueChange={(v) => setVecMode(v as VectorMode)}>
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
          <form onSubmit={handleRunVector} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#595959]">
                  {vecMode === 'colbert_maxsim' ? 'Multi-Vector Index' : 'Dense Index'}
                </label>
                {vecMode === 'colbert_maxsim' ? (
                  <Select
                    value={mvIndex}
                    onValueChange={setMvIndex}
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
                    onValueChange={setDenseIndex}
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
                  onChange={(e) => setTopK(e.target.value)}
                  className="font-mono-gamja tabular-nums"
                />
              </div>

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
                  onChange={(e) => setMvRaw(e.target.value)}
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
                    className="font-mono-gamja"
                  />
                </div>
                {vecMode === 'bm25_rrf' ? (
                  <div className="space-y-1">
                    <label className="block text-xs font-medium text-[#595959]">
                      Sparse / BM25 ({sparseIndex || 'none'})
                    </label>
                    <Input value={textQuery} onChange={(e) => setTextQuery(e.target.value)} />
                  </div>
                ) : (
                  <div className="space-y-1">
                    <label className="block text-xs font-medium text-[#595959]">
                      Payload Attribute
                    </label>
                    <Input
                      value={payloadAttr}
                      onChange={(e) => setPayloadAttr(e.target.value)}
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
                  onChange={(e) => setPayloadAttr(e.target.value)}
                  placeholder="Payload attribute"
                  className="font-mono-gamja text-xs"
                />
                <Input
                  value={payloadVal}
                  onChange={(e) => setPayloadVal(e.target.value)}
                  placeholder={payloadOp === 'range' ? 'Min value' : 'Value'}
                  className="text-xs"
                />
                <Input
                  value={payloadMax}
                  onChange={(e) => setPayloadMax(e.target.value)}
                  placeholder="Max value"
                  disabled={payloadOp !== 'range'}
                  className="text-xs"
                />
              </div>
            )}
          </form>

          {vecError && (
            <div className="rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
              {vecError}
            </div>
          )}

          {vecResult?.plan && <PlanBanner plan={vecResult.plan} />}

          <div className="overflow-hidden rounded-lg border border-[#e7e7e7]">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>#</TableHead>
                  <TableHead>Key</TableHead>
                  <TableHead>Score</TableHead>
                  <TableHead>Dense / Sparse</TableHead>
                  <TableHead>Item</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedVecHits.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="py-6 text-center text-xs text-[#595959]">
                      {vecResult ? 'No hits.' : 'Run a vector or hybrid query to inspect results.'}
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedVecHits.rows.map((hit, idx) => (
                    <TableRow key={`${pagedVecHits.window.start + idx}`}>
                      <TableCell className="font-mono-gamja tabular-nums">
                        #{pagedVecHits.window.start + idx + 1}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {formatTableKey(hit.key)}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs tabular-nums">
                        {Number.isFinite(hit.score) ? hit.score.toFixed(4) : '-'}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs tabular-nums text-[#595959]">
                        {hit.dense_rank != null ? `#${hit.dense_rank}` : '-'} /{' '}
                        {hit.sparse_rank != null ? `#${hit.sparse_rank}` : '-'}
                      </TableCell>
                      <TableCell className="max-w-xs truncate font-mono-gamja text-xs text-[#595959]">
                        {hit.item ? JSON.stringify(hit.item) : '-'}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={vecHits.length}
              page={pagedVecHits.window.page}
              pageSize={vecPageSize}
              onPageChange={setVecPage}
              onPageSizeChange={setVecPageSize}
              ariaLabel="User vector hits pagination"
            />
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>boto3 SDK Snippet</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                void navigator.clipboard
                  .writeText(boto3Snippet)
                  .then(() => toast('boto3 snippet copied.'))
              }
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Copy</span>
            </Button>
          </CardHeader>
          <CardContent>
            <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-[11px] text-[#161616]">
              {boto3Snippet}
            </pre>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>gamja_rag SDK Snippet</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                void navigator.clipboard
                  .writeText(ragSnippet)
                  .then(() => toast('gamja_rag snippet copied.'))
              }
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Copy</span>
            </Button>
          </CardHeader>
          <CardContent>
            <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-[11px] text-[#161616]">
              {ragSnippet}
            </pre>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
