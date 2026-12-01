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
        'flex items-baseline justify-between gap-4 border-b border-[#efefef] py-2 text-xs last:border-b-0',
        className,
      )}
    >
      <span className="text-[#595959]">{label}</span>
      <span className={cn('text-right text-[#161616]', mono && 'font-mono-gamja', valueClassName)}>
        {value}
      </span>
    </div>
  );
}
