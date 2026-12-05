import { Copy } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { QueryPlanBanner } from '@/components/shared/QueryPlanBanner';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { useToast } from '@/components/shared/ToastProvider';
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
  HybridSearchResponse,
  MultiVecSearchResponse,
  TableOverviewView,
} from '@/lib/types';
import { USER_TABLE_KEY_FORMAT } from './tableUtils';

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
  const vecHits = vecResult?.items ?? [];
  const pagedVecHits = paginateSlice(vecHits, vecPage, vecPageSize);

  return (
    <>
      {vecError && (
        <div className="rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
          {vecError}
        </div>
      )}

      {vecResult?.plan && <QueryPlanBanner plan={vecResult.plan} />}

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
              <TableEmptyRow
                colSpan={5}
                className="text-[#595959]"
                message={
                  vecResult ? 'No hits.' : 'Run a vector or hybrid query to inspect results.'
                }
              />
            ) : (
              pagedVecHits.rows.map((hit, idx) => (
                <TableRow key={`${pagedVecHits.window.start + idx}`}>
                  <TableCell className="font-mono-gamja tabular-nums">
                    #{pagedVecHits.window.start + idx + 1}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {formatTableKey(hit.key, USER_TABLE_KEY_FORMAT)}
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
          onPageChange={onVecPageChange}
          onPageSizeChange={onVecPageSizeChange}
          ariaLabel="User vector hits pagination"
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
          <CardTitle>boto3 SDK Snippet</CardTitle>
          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              void copy(boto3Snippet, {
                onSuccess: () => toast('boto3 snippet copied.'),
              })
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
              void copy(ragSnippet, {
                onSuccess: () => toast('gamja_rag snippet copied.'),
              })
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
  );
}
