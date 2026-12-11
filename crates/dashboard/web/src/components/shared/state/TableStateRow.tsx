import type * as React from 'react';
import { TableCell, TableRow } from '@/components/ui/table';
import { EmptyState } from './EmptyState';
import { ErrorState } from './ErrorState';
import { SkeletonLines } from './Skeleton';

export interface TableStateRowProps {
  colSpan: number;
  /** What the table lists, used in the error message (e.g. "Buckets"). */
  subject?: string;
  loading: boolean;
  error: Error | null;
  emptyMessage: string;
  /** Optional next step shown in the empty state, e.g. a "Create bucket" button. */
  emptyAction?: React.ReactNode;
  onRetry?: () => void;
}

/**
 * Body row for a table with no rows to show: distinguishes first load, a failed
 * load (persistent, retryable), and a genuinely empty result.
 */
export function TableStateRow({
  colSpan,
  subject,
  loading,
  error,
  emptyMessage,
  emptyAction,
  onRetry,
}: TableStateRowProps) {
  let content: React.ReactNode;
  if (error) {
    content = (
      <ErrorState
        error={error}
        subject={subject}
        onRetry={onRetry}
        retrying={loading}
        className="border-0 bg-transparent"
      />
    );
  } else if (loading) {
    content = <SkeletonLines lines={3} className="px-2 py-4" />;
  } else {
    content = <EmptyState title={emptyMessage} action={emptyAction} className="py-6" />;
  }
  return (
    <TableRow className="hover:bg-transparent">
      <TableCell colSpan={colSpan} className="p-3">
        {content}
      </TableCell>
    </TableRow>
  );
}
