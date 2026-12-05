import type * as React from 'react';
import { TableCell, TableRow } from '@/components/ui/table';
import { EmptyState } from './state/EmptyState';
import { SkeletonLines } from './state/Skeleton';

export interface TableEmptyRowProps {
  colSpan: number;
  message: string;
  /** First load still in flight: show a skeleton, not "nothing here". */
  loading?: boolean;
  /** Optional next step, e.g. a "Create bucket" button. */
  action?: React.ReactNode;
}

/** The single body row for a table with nothing to list. */
export function TableEmptyRow({ colSpan, message, loading = false, action }: TableEmptyRowProps) {
  return (
    <TableRow className="hover:bg-transparent">
      <TableCell colSpan={colSpan} className="p-3">
        {loading ? (
          <SkeletonLines lines={3} className="px-2 py-4" />
        ) : (
          <EmptyState title={message} action={action} className="py-6" />
        )}
      </TableCell>
    </TableRow>
  );
}
