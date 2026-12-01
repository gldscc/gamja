import { TableCell, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';

export interface TableEmptyRowProps {
  colSpan: number;
  message: string;
  className?: string;
}

export function TableEmptyRow({ colSpan, message, className }: TableEmptyRowProps) {
  return (
    <TableRow>
      <TableCell
        colSpan={colSpan}
        className={cn('py-6 text-center text-xs text-[#666666]', className)}
      >
        {message}
      </TableCell>
    </TableRow>
  );
}
