import { Copy } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { QueryPlanBanner } from '@/components/shared/QueryPlanBanner';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { useToast } from '@/components/shared/notifications';
import { formatItemPreview } from '@/components/shared/vectorQuery';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { formatTableKey } from '@/lib/format';
import type {
  HybridScoredItem,
  HybridSearchResponse,
  MultiVecSearchResponse,
  ScoredTableItem,
  TableOverviewView,
} from '@/lib/types';
import { USER_TABLE_KEY_FORMAT } from './tableUtils';
import { t } from '@/lib/i18n';

export interface VectorResultsPanelProps {
  vecError: string | null;
  vecResult: HybridSearchResponse | MultiVecSearchResponse | null;
  vecPage: number;
  onVecPageChange: (page: number) => void;
  vecPageSize: number;
  onVecPageSizeChange: (size: number) => void;
}

export function VectorResultsPanel({
  vecError,
  vecResult,
  vecPage,
  onVecPageChange,
  vecPageSize,
  onVecPageSizeChange,
}: VectorResultsPanelProps) {
  const vecHits: readonly (HybridScoredItem | ScoredTableItem)[] = vecResult?.items ?? [];
  const pagedVecHits = paginateSlice(vecHits, vecPage, vecPageSize);

  return (
    <>
      {vecError && (
        <div className="rounded-lg border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong">
          {vecError}
        </div>
      )}

      {vecResult?.plan && <QueryPlanBanner plan={vecResult.plan} />}

      <div className="overflow-hidden rounded-lg border border-line">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>#</TableHead>
              <TableHead>{t('tables.col_key')}</TableHead>
              <TableHead>{t('tables.col_score')}</TableHead>
              <TableHead>{t('tables.col_dense_sparse')}</TableHead>
              <TableHead>{t('tables.col_item')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedVecHits.rows.length === 0 ? (
              <TableEmptyRow
                colSpan={5}
                message={
                  vecResult ? t('tables.no_hits') : t('tables.run_hint')
                }
              />
            ) : (
              pagedVecHits.rows.map((hit, idx) => {
                const denseRank = 'dense_rank' in hit ? hit.dense_rank : null;
                const sparseRank = 'sparse_rank' in hit ? hit.sparse_rank : null;
                return (
                  <TableRow key={`${pagedVecHits.window.start + idx}`}>
                    <TableCell className="tabular-nums">
                      #{pagedVecHits.window.start + idx + 1}
                    </TableCell>
                    <TableCell className="font-code text-xs">
                      {formatTableKey(hit.key, USER_TABLE_KEY_FORMAT)}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {Number.isFinite(hit.score) ? hit.score.toFixed(4) : '-'}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums text-muted">
                      {denseRank != null ? `#${denseRank}` : '-'} /{' '}
                      {sparseRank != null ? `#${sparseRank}` : '-'}
                    </TableCell>
                    <TableCell className="max-w-xs truncate font-code text-xs text-muted">
                      {formatItemPreview(hit.item)}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={vecHits.length}
          page={pagedVecHits.window.page}
          pageSize={vecPageSize}
          onPageChange={onVecPageChange}
          onPageSizeChange={onVecPageSizeChange}
          ariaLabel={t('tables.hits_pagination')}
        />
      </div>
    </>
  );
}

export interface VectorSdkSnippetsProps {
  activeTable: TableOverviewView;
  tableEndpoint: string;
}

export function VectorSdkSnippets({ activeTable, tableEndpoint }: VectorSdkSnippetsProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const endpointUrl = tableEndpoint || 'https://table.gamja.local:8000';

  const boto3Snippet = `import boto3
ddb = boto3.client("dynamodb", endpoint_url="${endpointUrl}", region_name="us-east-1")
ddb.put_item(TableName="${activeTable.name}", Item={"${activeTable.partition_key.name}": {"S": "doc#1"}})
res = ddb.get_item(TableName="${activeTable.name}", Key={"${activeTable.partition_key.name}": {"S": "doc#1"}})`;

  const ragSnippet = `from gamja_rag import GamjaClient
client = GamjaClient("${endpointUrl}")
hits = client.hybrid_search("${activeTable.name}", dense_vector=[0.1, 0.2, 0.3], text_query="nvme latency", top_k=10, explain=True)`;

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>{t('tables.boto3_snippet')}</CardTitle>
          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              void copy(boto3Snippet, {
                onSuccess: () => toast(t('tables.boto3_copied')),
              })
            }
            icon={Copy}
          >
            {t('user.copy')}
          </Button>
        </CardHeader>
        <CardContent>
          <pre className="overflow-x-auto rounded-lg border border-line-soft bg-canvas p-3 font-code text-2xs text-ink">
            {boto3Snippet}
          </pre>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('tables.rag_snippet')}</CardTitle>
          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              void copy(ragSnippet, {
                onSuccess: () => toast(t('tables.rag_copied')),
              })
            }
            icon={Copy}
          >
            {t('user.copy')}
          </Button>
        </CardHeader>
        <CardContent>
          <pre className="overflow-x-auto rounded-lg border border-line-soft bg-canvas p-3 font-code text-2xs text-ink">
            {ragSnippet}
          </pre>
        </CardContent>
      </Card>
    </div>
  );
}
