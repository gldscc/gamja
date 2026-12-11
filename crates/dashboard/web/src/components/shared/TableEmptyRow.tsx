import type * as React from 'react';
import { TableStateRow } from './state/TableStateRow';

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
    <TableStateRow
      colSpan={colSpan}
      loading={loading}
      error={null}
      emptyMessage={message}
      emptyAction={action}
    />
  );
}
