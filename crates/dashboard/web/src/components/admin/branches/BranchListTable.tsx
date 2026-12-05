import { GitCompare, GitMerge, Trash2 } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BranchRef } from '@/lib/types';

export interface BranchListTableProps {
  branches: BranchRef[];
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
  onDiff: (branch: BranchRef) => void;
  onMerge: (branch: BranchRef) => void;
  onDelete: (branch: BranchRef) => void;
}

export function BranchListTable({
  branches,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  onDiff,
  onMerge,
  onDelete,
}: BranchListTableProps) {
  const paged = paginateSlice(branches, page, pageSize);

  return (
    <div className="overflow-hidden">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('branches.branch_id')}</TableHead>
            <TableHead>{t('branches.scope_kind')}</TableHead>
            <TableHead>{t('branches.base_gen')}</TableHead>
            <TableHead>{t('branches.overlay_keys')}</TableHead>
            <TableHead>{t('branches.status')}</TableHead>
            <TableHead className="text-right">Action</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableEmptyRow colSpan={6} message={t('branches.no_branches')} />
          ) : (
            paged.rows.map((b) => (
              <TableRow key={b.branch_id}>
                <TableCell className="font-mono-gamja font-semibold">{b.branch_id}</TableCell>
                <TableCell className="font-mono-gamja text-xs">
                  {b.scope.kind}:{b.scope.target}
                </TableCell>
                <TableCell className="font-mono-gamja tabular-nums text-xs">
                  g{number(b.base_generation)}
                </TableCell>
                <TableCell className="font-mono-gamja tabular-nums text-xs">
                  {number(b.overlay_key_count)}
                </TableCell>
                <TableCell>
                  <StatusLabel
                    state={b.status === 'active' ? 'active' : 'cordoned'}
                    label={b.status}
                  />
                </TableCell>
                <TableCell className="text-right">
                  <div className="inline-flex items-center gap-1.5">
                    <Button size="sm" variant="outline" onClick={() => onDiff(b)}>
                      <GitCompare className="h-3.5 w-3.5" />
                      <span>{t('branches.diff')}</span>
                    </Button>
                    {b.status === 'active' && (
                      <Button size="sm" variant="secondary" onClick={() => onMerge(b)}>
                        <GitMerge className="h-3.5 w-3.5" />
                        <span>{t('branches.merge')}</span>
                      </Button>
                    )}
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7 text-muted hover:text-danger-strong"
                      onClick={() => onDelete(b)}
                      aria-label={`Delete branch ${b.branch_id}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
      <PaginationBar
        total={branches.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        ariaLabel="Branches pagination"
      />
    </div>
  );
}
