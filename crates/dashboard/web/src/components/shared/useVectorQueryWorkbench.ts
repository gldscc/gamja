import * as React from 'react';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import type { hybridSearchTable, multiVecSearchTable } from '@/lib/api';
import type {
  HybridSearchResponse,
  MultiVecSearchResponse,
  TableOverviewView,
} from '@/lib/types';
import {
  buildPayloadFilter,
  clampTopK,
  parseMultiVectorInput,
  parseVectorInput,
  type PayloadOpKind,
} from './vectorQuery';

export type WorkbenchQueryMode =
  | 'dense_rabitq4'
  | 'bm25_rrf'
  | 'payload_prefilter'
  | 'colbert_maxsim';

interface VectorQueryWorkbenchParams<Mode extends WorkbenchQueryMode> {
  activeTable: TableOverviewView | null;
  csrfToken: string;
  branchRequestOptions: ValidatedBranchOptions;
  initialMode: Mode;
  hybridSearch: typeof hybridSearchTable;
  multiVecSearch: typeof multiVecSearchTable;
  mapError: (error: unknown) => string;
  multiVectorError: string;
}

/** Owns the form, submission identity, request construction, and cancellation
 * for both workbenches. The callers choose only their API surface and labels.
 */
export function useVectorQueryWorkbench<Mode extends WorkbenchQueryMode>({
  activeTable,
  csrfToken,
  branchRequestOptions,
  initialMode,
  hybridSearch,
  multiVecSearch,
  mapError,
  multiVectorError,
}: VectorQueryWorkbenchParams<Mode>) {
  const [mode, setModeValue] = React.useState(initialMode);
  const [denseIndex, setDenseIndex] = React.useState(activeTable?.vector_indexes[0]?.name ?? '');
  const [sparseIndex, setSparseIndex] = React.useState(activeTable?.sparse_indexes[0]?.name ?? '');
  const [multiVecIndex, setMultiVecIndex] = React.useState(
    activeTable?.multi_vector_indexes[0]?.name ?? '',
  );
  const [denseVecRaw, setDenseVecRaw] = React.useState('0.1, 0.2, 0.3, 0.4');
  const [textQuery, setTextQuery] = React.useState('nvme latency');
  const [multiVecRaw, setMultiVecRaw] = React.useState('[[0.1, 0.2], [0.3, 0.4]]');
  const [payloadAttr, setPayloadAttr] = React.useState(
    activeTable?.payload_indexes[0]?.attribute ?? '',
  );
  const [payloadOp, setPayloadOp] = React.useState<PayloadOpKind>('none');
  const [payloadVal, setPayloadVal] = React.useState('');
  const [payloadMax, setPayloadMax] = React.useState('');
  const [topK, setTopK] = React.useState('10');
  const [explain, setExplain] = React.useState(true);

  const queryAction = useAsyncAction({ mapError });
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);

  const previousTableRef = React.useRef(activeTable);
  React.useLayoutEffect(() => {
    const previousTable = previousTableRef.current;
    previousTableRef.current = activeTable;
    if (!activeTable) return;
    setDenseIndex((prev) =>
      activeTable.vector_indexes.some((index) => index.name === prev)
        ? prev
        : activeTable.vector_indexes[0]?.name ?? '',
    );
    setSparseIndex((prev) =>
      activeTable.sparse_indexes.some((index) => index.name === prev)
        ? prev
        : activeTable.sparse_indexes[0]?.name ?? '',
    );
    setMultiVecIndex((prev) =>
      activeTable.multi_vector_indexes.some((index) => index.name === prev)
        ? prev
        : activeTable.multi_vector_indexes[0]?.name ?? '',
    );
    setPayloadAttr((prev) => {
      if (activeTable.payload_indexes.some((index) => index.attribute === prev)) return prev;

      // The user form allows free-text attribute edits, including invalid input.
      // Preserve those edits across a same-table refresh; only replace a
      // removed selection, or initialize a newly available selection.
      if (
        previousTable &&
        previousTable.name === activeTable.name &&
        previousTable.table_id === activeTable.table_id &&
        !previousTable.payload_indexes.some((index) => index.attribute === prev) &&
        !(prev === '' && previousTable.payload_indexes.length === 0)
      ) {
        return prev;
      }
      return activeTable.payload_indexes[0]?.attribute ?? '';
    });
    if (activeTable.payload_indexes.length === 0) setPayloadOp('none');
  }, [activeTable]);

  function setMode(nextMode: Mode) {
    // The admin prefilter preset initializes an inactive operator on entry;
    // all modes retain explicit filter edits.
    if (mode !== nextMode && nextMode === 'payload_prefilter') {
      setPayloadOp((prev) => (prev === 'none' ? 'eq' : prev));
    }
    setModeValue(nextMode);
  }

  // Raw form values (including invalid edits), table identity and validated
  // branch/time-travel values define a submission, not metadata object identity.
  // Include the selected schema's validation fields so a changed dimension or
  // filter type also supersedes a query.
  const table = activeTable?.name ?? null;
  const tableId = activeTable?.table_id ?? null;
  const branchValid = branchRequestOptions !== null;
  const branchName = branchRequestOptions?.branchName ?? null;
  const asOfMs = branchRequestOptions?.asOfMs ?? null;
  const denseDimension =
    mode !== 'colbert_maxsim'
      ? activeTable?.vector_indexes.find((index) => index.name === denseIndex)?.dimension
      : undefined;
  const multiVecDimension =
    mode === 'colbert_maxsim'
      ? activeTable?.multi_vector_indexes.find((index) => index.name === multiVecIndex)?.dimensions
      : undefined;
  const payloadType =
    payloadOp !== 'none'
      ? activeTable?.payload_indexes.find((index) => index.attribute === payloadAttr)?.field_type
      : undefined;

  const query = React.useMemo(
    () => ({
      table,
      tableId,
      branchValid,
      branchName,
      asOfMs,
      mode,
      denseIndex,
      denseDimension,
      sparseIndex,
      multiVecIndex,
      multiVecDimension,
      denseVecRaw,
      textQuery,
      multiVecRaw,
      payloadAttr,
      payloadType,
      payloadOp,
      payloadVal,
      payloadMax,
      topK,
      explain,
    }),
    [
      table,
      tableId,
      branchValid,
      branchName,
      asOfMs,
      mode,
      denseIndex,
      denseDimension,
      sparseIndex,
      multiVecIndex,
      multiVecDimension,
      denseVecRaw,
      textQuery,
      multiVecRaw,
      payloadAttr,
      payloadType,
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

  // Hide superseded results in the changing render and cancel obsolete work
  // before the new form becomes interactive. useAsyncAction also aborts on unmount.
  React.useLayoutEffect(() => {
    reset();
    setSubmission(null);
    setPage(1);
  }, [query, reset]);

  async function handleRun(event: React.FormEvent) {
    event.preventDefault();
    if (query.table === null || !activeTable || !query.branchValid) return;
    const targetTable = query.table;
    setSubmission({ query, result: null });
    setPage(1);

    await queryAction.run(
      async (signal) => {
        const options = { ...branchRequestOptions, signal };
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
            query.multiVecDimension,
            multiVectorError,
          );
          return multiVecSearch(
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
            options,
          );
        }
        const useSparse = query.mode === 'bm25_rrf';
        const vec = parseVectorInput(query.denseVecRaw, query.denseDimension, useSparse);
        return hybridSearch(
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
          options,
        );
      },
      { onSuccess: (result) => setSubmission({ query, result }) },
    );
  }

  return {
    mode,
    setMode,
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
    error: current ? queryAction.error : null,
    result: current?.result ?? null,
    page,
    setPage,
    pageSize,
    setPageSize,
    handleRun,
  };
}
