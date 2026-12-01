import * as React from 'react';
import {
  buildPayloadFilter,
  clampTopK,
  parseMultiVectorInput,
  parseVectorInput,
  type PayloadOpKind,
} from '@/components/shared/vectorQuery';
import { ApiError, hybridSearchTable, multiVecSearchTable } from '@/lib/api';
import type {
  HybridSearchResponse,
  MultiVecSearchResponse,
  TableOverviewView,
} from '@/lib/types';

export type WorkbenchPresetMode =
  | 'dense_rabitq4'
  | 'bm25_rrf'
  | 'payload_prefilter'
  | 'colbert_maxsim';

export interface VectorWorkbenchState {
  mode: WorkbenchPresetMode;
  setMode: (mode: WorkbenchPresetMode) => void;
  activeTable: TableOverviewView | null;
  setTableName: (name: string) => void;
  denseIndex: string;
  setDenseIndex: (name: string) => void;
  sparseIndex: string;
  multiVecIndex: string;
  setMultiVecIndex: (name: string) => void;
  denseVecRaw: string;
  setDenseVecRaw: (raw: string) => void;
  textQuery: string;
  setTextQuery: (query: string) => void;
  multiVecRaw: string;
  setMultiVecRaw: (raw: string) => void;
  payloadAttr: string;
  setPayloadAttr: (attr: string) => void;
  payloadOp: PayloadOpKind;
  setPayloadOp: (op: PayloadOpKind) => void;
  payloadVal: string;
  setPayloadVal: (val: string) => void;
  payloadMax: string;
  setPayloadMax: (val: string) => void;
  topK: string;
  setTopK: (topK: string) => void;
  explain: boolean;
  setExplain: (explain: boolean) => void;
  busy: boolean;
  error: string;
  result: HybridSearchResponse | MultiVecSearchResponse | null;
  page: number;
  setPage: (page: number) => void;
  pageSize: number;
  setPageSize: (size: number) => void;
  handleRun: (event: React.FormEvent) => Promise<void>;
}

export function useVectorWorkbenchState({
  tables,
  selectedTableName,
  csrfToken,
}: {
  tables: TableOverviewView[];
  selectedTableName?: string;
  csrfToken: string;
}): VectorWorkbenchState {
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

  async function handleRun(event: React.FormEvent) {
    event.preventDefault();
    if (!activeTable) return;
    setBusy(true);
    setError('');
    setPage(1);
    const parsedTopK = clampTopK(topK);
    const filter = buildPayloadFilter(payloadAttr, payloadOp, payloadVal, payloadMax);

    try {
      if (mode === 'colbert_maxsim') {
        const parsedMulti = parseMultiVectorInput(
          multiVecRaw,
          'Multi-vector query must be a non-empty JSON array of vectors',
        );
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

  return {
    mode,
    setMode,
    activeTable,
    setTableName,
    denseIndex,
    setDenseIndex,
    sparseIndex,
    multiVecIndex,
    setMultiVecIndex,
    denseVecRaw,
    setDenseVecRaw,
    textQuery,
    setTextQuery,
    multiVecRaw,
    setMultiVecRaw,
    payloadAttr,
    setPayloadAttr,
    payloadOp,
    setPayloadOp,
    payloadVal,
    setPayloadVal,
    payloadMax,
    setPayloadMax,
    topK,
    setTopK,
    explain,
    setExplain,
    busy,
    error,
    result,
    page,
    setPage,
    pageSize,
    setPageSize,
    handleRun,
  };
}
