import { cn } from '@/lib/utils';

export interface KeyValueRowProps {
  label: string;
  value: string;
  mono?: boolean;
  valueClassName?: string;
  className?: string;
}

export function KeyValueRow({
  label,
  value,
  mono = false,
  valueClassName,
  className,
}: KeyValueRowProps) {
  return (
    <div
      className={cn(
        'flex items-baseline justify-between gap-4 border-b border-line-soft py-2 text-xs last:border-b-0',
        className,
      )}
    >
      <span className="text-muted">{label}</span>
      <span className={cn('text-right text-ink', mono && 'font-mono-gamja', valueClassName)}>
        {value}
      </span>
    </div>
  );
}
