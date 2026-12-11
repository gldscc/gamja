import { t } from '@/lib/i18n';
import * as React from 'react';
import {
  buildPayloadFilter,
  clampTopK,
  parseMultiVectorInput,
  parseVectorInput,
  type PayloadOpKind,
} from '@/components/shared/vectorQuery';
import { useAsyncAction } from '@/hooks/useAsyncAction';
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

export function useWorkbenchState({
  tables,
  selectedTableName,
  csrfToken,
}: {
  tables: TableOverviewView[];
  selectedTableName?: string;
  csrfToken: string;
}): VectorWorkbenchState {
  const [mode, setModeValue] = React.useState<WorkbenchPresetMode>('dense_rabitq4');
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
  const queryAction = useAsyncAction({
    mapError: (err) => {
      if (err instanceof ApiError) return t('vector.query_failed_status', { status: err.status });
      if (err instanceof Error) return err.message;
      return t('vector.query_failed');
    },
  });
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
    // A table with no payload fields has no selected filter. Reflect that
    // explicitly in the form rather than dropping an active filter at submit.
    if (activeTable.payload_indexes.length === 0) setPayloadOp('none');
    setPayloadAttr((prev) =>
      activeTable.payload_indexes.some((p) => p.attribute === prev)
        ? prev
        : activeTable.payload_indexes[0]?.attribute ?? '',
    );
  }, [activeTable]);

  function setMode(nextMode: WorkbenchPresetMode) {
    // All modes share the same filter. The prefilter preset initializes an
    // inactive operator on entry, without overriding explicit operator edits.
    if (mode !== nextMode && nextMode === 'payload_prefilter') {
      setPayloadOp((prev) => (prev === 'none' ? 'eq' : prev));
    }
    setModeValue(nextMode);
  }

  // Raw form values are part of the identity too, so even an invalid edit
  // supersedes the previous query. Table metadata refreshes alone do not.
  const table = activeTable?.name ?? null;
  const tableId = activeTable?.table_id ?? null;
  const query = React.useMemo(
    () => ({
      table,
      tableId,
      mode,
      denseIndex,
      sparseIndex,
      multiVecIndex,
      denseVecRaw,
      textQuery,
      multiVecRaw,
      payloadAttr,
      payloadOp,
      payloadVal,
      payloadMax,
      topK,
      explain,
    }),
    [
      table,
      tableId,
      mode,
      denseIndex,
      sparseIndex,
      multiVecIndex,
      denseVecRaw,
      textQuery,
      multiVecRaw,
      payloadAttr,
      payloadOp,
      payloadVal,
      payloadMax,
      topK,
      explain,
    ],
  );
  const [submission, setSubmission] = React.useState<{
    query: typeof query;
    result: HybridSearchResponse | MultiVecSearchResponse | null;
  } | null>(null);
  const current = submission?.query === query ? submission : null;
  const { reset } = queryAction;

  // Cancel in-flight work on committed form changes, before the new form is
  // interactive. The identity check above also hides a superseded result
  // during the render that changes the query.
  React.useLayoutEffect(() => {
    reset();
    setSubmission(null);
    setPage(1);
  }, [query, reset]);

  async function handleRun(event: React.FormEvent) {
    event.preventDefault();
    if (query.table === null || !activeTable) return;
    const targetTable = query.table;
    setSubmission({ query, result: null });
    setPage(1);

    await queryAction.run(
      async (signal) => {
        const parsedTopK = clampTopK(query.topK);
        const filter = buildPayloadFilter(
          query.payloadAttr,
          query.payloadOp,
          query.payloadVal,
          query.payloadMax,
          activeTable.payload_indexes,
        );
        if (query.mode === 'colbert_maxsim') {
          const parsedMulti = parseMultiVectorInput(
            query.multiVecRaw,
            activeTable.multi_vector_indexes.find((index) => index.name === query.multiVecIndex)
              ?.dimensions,
            t('vector.multi_vector_invalid'),
          );
          return multiVecSearchTable(
            targetTable,
            {
              index_name: query.multiVecIndex,
              query_vectors: parsedMulti,
              payload_filter: filter,
              top_k: parsedTopK,
              explain: query.explain,
              include_item: true,
            },
            csrfToken,
            { signal },
          );
        }
        const useSparse = query.mode === 'bm25_rrf';
        const vec = parseVectorInput(
          query.denseVecRaw,
          activeTable.vector_indexes.find((index) => index.name === query.denseIndex)?.dimension,
          useSparse,
        );
        return hybridSearchTable(
          targetTable,
          {
            dense_index: vec === null ? null : query.denseIndex,
            dense_vector: vec,
            sparse_index: useSparse && query.sparseIndex ? query.sparseIndex : null,
            text_query: useSparse && query.textQuery.trim() ? query.textQuery.trim() : null,
            fusion: useSparse ? { Rrf: { k: 60 } } : null,
            payload_filter: filter,
            top_k: parsedTopK,
            explain: query.explain,
            include_item: true,
          },
          csrfToken,
          { signal },
        );
      },
      { onSuccess: (result) => setSubmission({ query, result }) },
    );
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
    busy: current !== null && queryAction.loading,
    error: current ? queryAction.error ?? '' : '',
    result: current?.result ?? null,
    page,
    setPage,
    pageSize,
    setPageSize,
    handleRun,
  };
}
