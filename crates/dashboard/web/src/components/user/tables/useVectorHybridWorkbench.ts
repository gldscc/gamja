import { useVectorQueryWorkbench } from '@/components/shared/useVectorQueryWorkbench';
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import { ApiError, userHybridSearchTable, userMultiVecSearchTable } from '@/lib/api';
import type { TableOverviewView } from '@/lib/types';
import type { VectorMode } from './tableUtils';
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
  const {
    mode: vecMode,
    setMode: setVecMode,
    multiVecIndex: mvIndex,
    setMultiVecIndex: setMvIndex,
    multiVecRaw: mvRaw,
    setMultiVecRaw: setMvRaw,
    busy: vecBusy,
    error: vecError,
    result: vecResult,
    page: vecPage,
    setPage: setVecPage,
    pageSize: vecPageSize,
    setPageSize: setVecPageSize,
    handleRun: handleRunVector,
    ...fields
  } = useVectorQueryWorkbench<VectorMode>({
    activeTable,
    csrfToken,
    branchRequestOptions,
    initialMode: 'dense_rabitq4',
    hybridSearch: userHybridSearchTable,
    multiVecSearch: userMultiVecSearchTable,
    mapError: (err) =>
      err instanceof ApiError
        ? t('tables.search_failed_status', { status: err.status })
        : err instanceof Error
          ? err.message
          : t('tables.search_failed'),
    multiVectorError: t('tables.mv_query_invalid'),
  });

  return {
    ...fields,
    vecMode,
    setVecMode,
    mvIndex,
    setMvIndex,
    mvRaw,
    setMvRaw,
    vecBusy,
    vecError,
    vecResult,
    vecPage,
    setVecPage,
    vecPageSize,
    setVecPageSize,
    handleRunVector,
  };
}
