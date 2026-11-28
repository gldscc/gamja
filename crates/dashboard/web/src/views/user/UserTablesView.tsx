import * as React from 'react';
import {
  ChevronRight,
  Copy,
  Database,
  FileJson,
  Play,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import { BranchTimeTravelBar, parseAsOfMs } from '@/components/shared/BranchTimeTravelBar';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  ApiError,
  createUserTable,
  deleteUserTable,
  deleteUserTableItem,
  getUserEndpoints,
  getUserTables,
  putUserTableItem,
  queryUserTableItems,
  updateUserTableItem,
  userHybridSearchTable,
  userMultiVecSearchTable,
} from '@/lib/api';
import { byteText, compact, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  HybridSearchResponse,
  Locale,
  MultiVecSearchResponse,
  PayloadFilter,
  QueryPlanInfo,
  TableItemRecord,
  TableOverviewView,
} from '@/lib/types';

export interface UserTablesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedTableName: string | null;
  onSelectTableName: (name: string | null) => void;
  onTablesLoaded?: (tables: TableOverviewView[]) => void;
}

type VectorMode = 'dense_rabitq4' | 'bm25_rrf' | 'colbert_maxsim';
type PayloadOpKind = 'none' | 'eq' | 'range' | 'booleq' | 'tag';

function formatKeyScalar(scalar: unknown): string {
  if (scalar == null || typeof scalar !== 'object') return scalar == null ? '' : String(scalar);
  const obj = scalar as Record<string, unknown>;
  if ('String' in obj) return String(obj.String);
  if ('Number' in obj) return String(obj.Number);
  if ('S' in obj) return String(obj.S);
  if ('N' in obj) return String(obj.N);
  return JSON.stringify(obj);
}

function formatTableKey(key: Record<string, unknown> | undefined): string {
  if (!key) return '-';
  const pk = formatKeyScalar(key.pk ?? key.partition_key);
  const sk = key.sk ?? key.sort_key;
  return sk != null ? `${pk} / ${formatKeyScalar(sk)}` : pk || JSON.stringify(key);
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
  return {
    TagContainsAny: {
      attribute: attr,
      tags: val
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    },
  };
}

function extractItemKey(item: TableItemRecord, table: TableOverviewView): Record<string, unknown> {
  const pkName = table.partition_key.name;
  const skName = table.sort_key?.name;
  const out: Record<string, unknown> = {};
  if (pkName in item) out[pkName] = item[pkName];
  if (skName && skName in item) out[skName] = item[skName];
  return Object.keys(out).length > 0 ? out : item;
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

export function UserTablesView({
  csrfToken,
  locale,
  selectedTableName,
  onSelectTableName,
  onTablesLoaded,
}: UserTablesViewProps) {
  const { toast } = useToast();

  // Table inventory state
  const [tables, setTables] = React.useState<TableOverviewView[]>([]);
  const [tableEndpoint, setTableEndpoint] = React.useState<string>('');
  const [filter, setFilter] = React.useState('');
  const [tablePage, setTablePage] = React.useState(1);
  const [tablePageSize, setTablePageSize] = React.useState(10);
  const [loading, setLoading] = React.useState(true);
  const [deleteTableTarget, setDeleteTableTarget] = React.useState<TableOverviewView | null>(null);

  // Create table sheet state
  const [createOpen, setCreateOpen] = React.useState(false);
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

  // Selected table Items tab state
  const [activeTab, setActiveTab] = React.useState<'items' | 'vector'>('items');
  const [selectedBranch, setSelectedBranch] = React.useState('main');
  const [asOfInput, setAsOfInput] = React.useState('');
  const [itemMode, setItemMode] = React.useState<'scan' | 'query' | 'get'>('scan');
  const [queryPk, setQueryPk] = React.useState('');
  const [querySk, setQuerySk] = React.useState('');
  const [items, setItems] = React.useState<TableItemRecord[]>([]);
  const [itemsLoading, setItemsLoading] = React.useState(false);
  const [itemPage, setItemPage] = React.useState(1);
  const [itemPageSize, setItemPageSize] = React.useState(10);

  // Put / Update / Delete item dialog
  const [itemEditorOpen, setItemEditorOpen] = React.useState(false);
  const [itemEditorMode, setItemEditorMode] = React.useState<'put' | 'update'>('put');
  const [editingKey, setEditingKey] = React.useState<Record<string, unknown> | null>(null);
  const [itemJson, setItemJson] = React.useState('{\n  "pk": "doc#1",\n  "sk": "v1"\n}');
  const [deleteItemTarget, setDeleteItemTarget] = React.useState<TableItemRecord | null>(null);

  // Vector & Hybrid workbench state
  const [vecMode, setVecMode] = React.useState<VectorMode>('dense_rabitq4');
  const [denseIndex, setDenseIndex] = React.useState('');
  const [sparseIndex, setSparseIndex] = React.useState('');
  const [mvIndex, setMvIndex] = React.useState('');
  const [denseVecRaw, setDenseVecRaw] = React.useState('0.1, 0.2, 0.3, 0.4');
  const [textQuery, setTextQuery] = React.useState('nvme latency');
  const [mvRaw, setMvRaw] = React.useState('[[0.1, 0.2], [0.3, 0.4]]');
  const [payloadAttr, setPayloadAttr] = React.useState('');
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

  const loadTables = React.useCallback(async () => {
    setLoading(true);
    try {
      const [res, epRes] = await Promise.all([
        getUserTables(),
        getUserEndpoints().catch(() => null),
      ]);
      const list = res.tables ?? [];
      setTables(list);
      onTablesLoaded?.(list);
      if (epRes?.table || epRes?.dynamodb) {
        setTableEndpoint(epRes.table || epRes.dynamodb || '');
      }
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 404)) {
        toast('Failed to load user tables.', 'error');
      }
      setTables([]);
    } finally {
      setLoading(false);
    }
  }, [onTablesLoaded, toast]);

  React.useEffect(() => {
    void loadTables();
  }, [loadTables]);

  const activeTable = React.useMemo(
    () => tables.find((tbl) => tbl.name === selectedTableName) ?? null,
    [tables, selectedTableName],
  );

  const branchRequestOptions = React.useMemo(() => {
    const asOfMs = parseAsOfMs(asOfInput);
    const hasBranch = Boolean(selectedBranch && selectedBranch !== 'main');
    if (!hasBranch && !asOfMs) return undefined;
    return {
      ...(hasBranch ? { branchName: selectedBranch } : {}),
      ...(asOfMs ? { asOfMs } : {}),
    };
  }, [selectedBranch, asOfInput]);

  const loadItems = React.useCallback(
    async (tableName: string, mode: 'scan' | 'query' | 'get', pk: string, sk: string) => {
      setItemsLoading(true);
      try {
        const res = await queryUserTableItems(
          tableName,
          {
            mode,
            ...(pk.trim() ? { pk: pk.trim() } : {}),
            ...(sk.trim() ? { sk: sk.trim() } : {}),
            limit: 100,
          },
          csrfToken,
          branchRequestOptions,
        );
        setItems(res.items ?? []);
        setItemPage(1);
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 404)) {
          toast('Failed to query table items.', 'error');
        }
        setItems([]);
      } finally {
        setItemsLoading(false);
      }
    },
    [csrfToken, toast, branchRequestOptions],
  );

  React.useEffect(() => {
    setSelectedBranch('main');
    setAsOfInput('');
  }, [selectedTableName]);

  React.useEffect(() => {
    if (!activeTable) {
      setItems([]);
      setVecResult(null);
      return;
    }
    setDenseIndex(activeTable.vector_indexes[0]?.name ?? '');
    setSparseIndex(activeTable.sparse_indexes[0]?.name ?? '');
    setMvIndex(activeTable.multi_vector_indexes[0]?.name ?? '');
    setPayloadAttr(activeTable.payload_indexes[0]?.attribute ?? '');
    setVecResult(null);
    setVecError('');
    void loadItems(activeTable.name, 'scan', '', '');
  }, [activeTable, loadItems]);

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
      setCreateOpen(false);
      setNewName('');
      await loadTables();
    } catch (err) {
      toast(
        err instanceof ApiError ? `Create failed (${err.status}).` : 'Failed to create table.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteTable() {
    if (!deleteTableTarget || busy) return;
    setBusy(true);
    try {
      await deleteUserTable(deleteTableTarget.name, csrfToken);
      toast(`Deleted table ${deleteTableTarget.name}.`, 'success');
      if (selectedTableName === deleteTableTarget.name) {
        onSelectTableName(null);
      }
      setDeleteTableTarget(null);
      await loadTables();
    } catch (err) {
      toast(
        err instanceof ApiError ? `Delete failed (${err.status}).` : 'Failed to delete table.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveItem(e: React.FormEvent) {
    e.preventDefault();
    if (!activeTable || busy) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(itemJson) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Item JSON must be an object.');
      }
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Invalid JSON.', 'error');
      return;
    }

    setBusy(true);
    try {
      if (itemEditorMode === 'put') {
        await putUserTableItem(activeTable.name, parsed, csrfToken, branchRequestOptions);
        toast('Item saved.', 'success');
      } else {
        await updateUserTableItem(
          activeTable.name,
          editingKey ?? extractItemKey(parsed, activeTable),
          parsed,
          csrfToken,
          branchRequestOptions,
        );
        toast('Item updated.', 'success');
      }
      setItemEditorOpen(false);
      await loadItems(activeTable.name, itemMode, queryPk, querySk);
    } catch (err) {
      toast(err instanceof ApiError ? `Save failed (${err.status}).` : 'Save failed.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteItem() {
    if (!activeTable || !deleteItemTarget || busy) return;
    setBusy(true);
    try {
      await deleteUserTableItem(
        activeTable.name,
        extractItemKey(deleteItemTarget, activeTable),
        csrfToken,
        branchRequestOptions,
      );
      toast('Item deleted.', 'success');
      setDeleteItemTarget(null);
      await loadItems(activeTable.name, itemMode, queryPk, querySk);
    } catch (err) {
      toast(err instanceof ApiError ? `Delete failed (${err.status}).` : 'Delete failed.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleRunVector(e: React.FormEvent) {
    e.preventDefault();
    if (!activeTable) return;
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

  // Table list view
  if (!activeTable) {
    const filtered = tables.filter((tbl) =>
      (tbl.name ?? '').toLowerCase().includes(filter.trim().toLowerCase()),
    );
    const paged = paginateSlice(filtered, tablePage, tablePageSize);

    return (
      <div className="space-y-4">
        <Card className="overflow-hidden">
          <CardHeader className="flex-wrap">
            <CardTitle>{t('user.tables', undefined, locale)}</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-56">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#595959]" />
                <Input
                  value={filter}
                  onChange={(e) => {
                    setFilter(e.target.value);
                    setTablePage(1);
                  }}
                  placeholder={t('filter.search', undefined, locale)}
                  aria-label="Filter tables"
                  className="pl-8 text-xs"
                />
              </div>
              <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>New table</span>
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void loadTables()}
                disabled={loading}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{t('nav.refresh', undefined, locale)}</span>
              </Button>
            </div>
          </CardHeader>

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Table</TableHead>
                <TableHead>Primary Key</TableHead>
                <TableHead>Vector / Sparse / MV</TableHead>
                <TableHead>Items / Size</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-8 text-center text-xs text-[#595959]">
                    {loading ? 'Loading tables...' : 'No tables found in this scope.'}
                  </TableCell>
                </TableRow>
              ) : (
                paged.rows.map((tbl) => (
                  <TableRow key={tbl.name}>
                    <TableCell>
                      <button
                        type="button"
                        onClick={() => onSelectTableName(tbl.name)}
                        className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-[#161616] hover:underline"
                      >
                        <Database className="h-3.5 w-3.5 text-[#595959]" />
                        <span>{tbl.name}</span>
                        <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                      </button>
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {tbl.partition_key.name} ({tbl.partition_key.kind})
                      {tbl.sort_key ? ` / ${tbl.sort_key.name} (${tbl.sort_key.kind})` : ''}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums text-[#595959]">
                      {tbl.vector_indexes.length} dense · {tbl.sparse_indexes.length} sparse ·{' '}
                      {tbl.multi_vector_indexes.length} mv
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {compact(tbl.metrics.item_count)} / {byteText(tbl.metrics.total_bytes)}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                        onClick={() => setDeleteTableTarget(tbl)}
                        aria-label={`Delete table ${tbl.name}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>

          <PaginationBar
            total={filtered.length}
            page={paged.window.page}
            pageSize={tablePageSize}
            onPageChange={setTablePage}
            onPageSizeChange={setTablePageSize}
            ariaLabel="User tables pagination"
          />
        </Card>

        <Sheet open={createOpen} onOpenChange={setCreateOpen}>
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
                    <span className="text-xs font-medium text-[#161616]">Sparse Index (BM25 / SPLADE)</span>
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
                <Button type="button" variant="ghost" onClick={() => setCreateOpen(false)}>
                  {t('op.cancel', undefined, locale)}
                </Button>
                <Button type="submit" variant="primary" disabled={busy || !newName.trim()}>
                  {busy ? 'Creating...' : t('user.create', undefined, locale)}
                </Button>
              </SheetFooter>
            </form>
          </SheetContent>
        </Sheet>

        <AlertDialog
          open={Boolean(deleteTableTarget)}
          onOpenChange={(open) => {
            if (!open) setDeleteTableTarget(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete table</AlertDialogTitle>
              <AlertDialogDescription>
                Permanently delete table {deleteTableTarget?.name}?
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
              <AlertDialogAction variant="danger" onClick={() => void handleDeleteTable()}>
                {t('user.delete', undefined, locale)}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    );
  }

  // Selected table workspace
  const pagedItems = paginateSlice(items, itemPage, itemPageSize);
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
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={() => onSelectTableName(null)}>
            {t('user.tables', undefined, locale)}
          </Button>
          <span className="text-[#595959]">/</span>
          <span className="font-mono-gamja font-semibold text-[#161616]">{activeTable.name}</span>
        </div>

        <Button
          variant="secondary"
          size="sm"
          onClick={() => void loadItems(activeTable.name, itemMode, queryPk, querySk)}
          disabled={itemsLoading}
        >
          <RefreshCw className="h-3.5 w-3.5" />
          <span>{t('nav.refresh', undefined, locale)}</span>
        </Button>
      </div>

      <BranchTimeTravelBar
        csrfToken={csrfToken}
        locale={locale}
        scope={{ kind: 'table', target: activeTable.name }}
        selectedBranch={selectedBranch}
        onSelectBranch={setSelectedBranch}
        asOfInput={asOfInput}
        onAsOfInputChange={setAsOfInput}
      />

      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as 'items' | 'vector')}>
        <TabsList>
          <TabsTrigger value="items">Items</TabsTrigger>
          <TabsTrigger value="vector">Vector & Hybrid</TabsTrigger>
        </TabsList>

        <TabsContent value="items" className="space-y-4">
          <Card className="overflow-hidden">
            <CardHeader className="flex-wrap">
              <CardTitle>Items Explorer</CardTitle>
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  value={itemMode}
                  onValueChange={(v) => setItemMode(v as 'scan' | 'query' | 'get')}
                >
                  <SelectTrigger size="sm" className="w-[110px]" aria-label="Item query mode">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="scan">Scan</SelectItem>
                    <SelectItem value="query">Query</SelectItem>
                    <SelectItem value="get">GetItem</SelectItem>
                  </SelectContent>
                </Select>
                {itemMode !== 'scan' && (
                  <>
                    <Input
                      value={queryPk}
                      onChange={(e) => setQueryPk(e.target.value)}
                      placeholder={`${activeTable.partition_key.name} value`}
                      className="w-36 font-mono-gamja text-xs"
                    />
                    {activeTable.sort_key && (
                      <Input
                        value={querySk}
                        onChange={(e) => setQuerySk(e.target.value)}
                        placeholder={`${activeTable.sort_key.name} (optional)`}
                        className="w-36 font-mono-gamja text-xs"
                      />
                    )}
                  </>
                )}
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void loadItems(activeTable.name, itemMode, queryPk, querySk)}
                  disabled={itemsLoading}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>Run</span>
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => {
                    setItemEditorMode('put');
                    setEditingKey(null);
                    const seed: Record<string, unknown> = {
                      [activeTable.partition_key.name]: 'item#1',
                    };
                    if (activeTable.sort_key) {
                      seed[activeTable.sort_key.name] = 'v1';
                    }
                    setItemJson(JSON.stringify(seed, null, 2));
                    setItemEditorOpen(true);
                  }}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>PutItem</span>
                </Button>
              </div>
            </CardHeader>

            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Key</TableHead>
                  <TableHead>Payload JSON</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedItems.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={3} className="py-8 text-center text-xs text-[#595959]">
                      {itemsLoading ? 'Loading items...' : 'No items returned.'}
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedItems.rows.map((item, idx) => {
                    const keyObj = extractItemKey(item, activeTable);
                    return (
                      <TableRow key={`${pagedItems.window.start + idx}`}>
                        <TableCell className="font-mono-gamja text-xs font-medium">
                          {formatTableKey(keyObj)}
                        </TableCell>
                        <TableCell className="max-w-lg truncate font-mono-gamja text-xs text-[#595959]">
                          {JSON.stringify(item)}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => {
                                setItemEditorMode('update');
                                setEditingKey(keyObj);
                                setItemJson(JSON.stringify(item, null, 2));
                                setItemEditorOpen(true);
                              }}
                            >
                              <FileJson className="h-3.5 w-3.5" />
                              <span>Edit</span>
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                              onClick={() => setDeleteItemTarget(item)}
                              aria-label="Delete item"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>

            <PaginationBar
              total={items.length}
              page={pagedItems.window.page}
              pageSize={itemPageSize}
              onPageChange={setItemPage}
              onPageSizeChange={setItemPageSize}
              ariaLabel="Table items pagination"
            />
          </Card>
        </TabsContent>

        <TabsContent value="vector" className="space-y-4">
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
                    <label className="block text-xs font-medium text-[#595959]">
                      Payload Filter
                    </label>
                    <Select
                      value={payloadOp}
                      onValueChange={(v) => setPayloadOp(v as PayloadOpKind)}
                    >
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
        </TabsContent>
      </Tabs>

      <Dialog open={itemEditorOpen} onOpenChange={setItemEditorOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{itemEditorMode === 'put' ? 'PutItem' : 'UpdateItem'}</DialogTitle>
            <DialogDescription>Edit item JSON for {activeTable.name}.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSaveItem} className="space-y-3">
            <textarea
              rows={10}
              value={itemJson}
              onChange={(e) => setItemJson(e.target.value)}
              aria-label="Item JSON"
              className="w-full rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 font-mono-gamja text-xs text-[#161616] focus:border-[#161616] focus:outline-none"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => setItemEditorOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Saving...' : 'Save Item'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteItemTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteItemTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete item</AlertDialogTitle>
            <AlertDialogDescription>
              Delete item {deleteItemTarget ? formatTableKey(extractItemKey(deleteItemTarget, activeTable)) : ''}?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteItem()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
