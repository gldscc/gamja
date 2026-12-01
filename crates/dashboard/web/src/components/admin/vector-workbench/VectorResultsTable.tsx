import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { formatItemPreview, formatTableKey } from '@/components/shared/vectorQuery';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number } from '@/lib/format';
import type { HybridScoredItem, ScoredTableItem } from '@/lib/types';

export interface VectorResultsTableProps {
  hits: readonly (HybridScoredItem | ScoredTableItem)[];
  hasResult: boolean;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
}

export function VectorResultsTable({
  hits,
  hasResult,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
}: VectorResultsTableProps) {
  const pagedHits = paginateSlice(hits, page, pageSize);

  return (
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
            <TableEmptyRow
              colSpan={6}
              message={
                hasResult
                  ? 'No matching items returned.'
                  : 'Select a table and run a query to inspect execution plan and scored hits.'
              }
            />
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
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        ariaLabel="Vector search results pagination"
      />
    </div>
  );
}
