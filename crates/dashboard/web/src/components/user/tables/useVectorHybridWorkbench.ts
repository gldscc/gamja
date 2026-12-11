import * as React from 'react';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import { ApiError, userHybridSearchTable, userMultiVecSearchTable } from '@/lib/api';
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
  type VectorMode,
} from './tableUtils';
import { t } from '@/lib/i18n';

export interface UseVectorHybridWorkbenchParams {
  activeTable: TableOverviewView;
  csrfToken: string;
  branchRequestOptions: ValidatedBranchOptions;
}

export function useVectorHybridWorkbench({
  activeTable,
  csrfToken,
  branchRequestOptions,
}: UseVectorHybridWorkbenchParams) {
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

  const vecAction = useAsyncAction({
    mapError: (err) =>
      err instanceof ApiError
        ? t('tables.search_failed_status', { status: err.status })
        : err instanceof Error
          ? err.message
          : t('tables.search_failed'),
  });
  const { reset: resetVecAction } = vecAction;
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
    if (activeTable.payload_indexes.length === 0) setPayloadOp('none');
  }, [activeTable]);

  React.useLayoutEffect(() => {
    setVecResult(null);
    resetVecAction();
  }, [activeTable, branchRequestOptions, resetVecAction]);

  async function handleRunVector(e: React.FormEvent) {
    e.preventDefault();
    if (branchRequestOptions === null) return;
    setVecPage(1);
    const parsedTopK = clampTopK(topK);

    setVecResult(null);
    await vecAction.run(
      async () => {
        const filterObj = buildPayloadFilter(
          payloadAttr,
          payloadOp,
          payloadVal,
          payloadMax,
          activeTable.payload_indexes,
        );
        if (vecMode === 'colbert_maxsim') {
          const parsedMulti = parseMultiVectorInput(
            mvRaw,
            activeTable.multi_vector_indexes.find((index) => index.name === mvIndex)?.dimensions,
            t('tables.mv_query_invalid'),
          );
          return userMultiVecSearchTable(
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
        }
        const useSparse = vecMode === 'bm25_rrf';
        const vec = parseVectorInput(
          denseVecRaw,
          activeTable.vector_indexes.find((index) => index.name === denseIndex)?.dimension,
          useSparse,
        );
        return userHybridSearchTable(
          activeTable.name,
          {
            dense_index: vec === null ? null : denseIndex,
            dense_vector: vec,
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
      },
      { onSuccess: setVecResult },
    );
  }

  return {
    vecMode,
    setVecMode,
    denseIndex,
    setDenseIndex,
    sparseIndex,
    mvIndex,
    setMvIndex,
    denseVecRaw,
    setDenseVecRaw,
    textQuery,
    setTextQuery,
    mvRaw,
    setMvRaw,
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
    vecBusy: vecAction.loading,
    vecError: vecAction.error,
    vecResult,
    vecPage,
    setVecPage,
    vecPageSize,
    setVecPageSize,
    handleRunVector,
  };
}
