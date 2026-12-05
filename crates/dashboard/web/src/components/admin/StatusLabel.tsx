import { type StatusTone, statusLabel, statusTone } from '@/lib/format';
import { cn } from '@/lib/utils';

const DOT_CLASSES: Record<StatusTone, string> = {
  success: 'bg-success',
  neutral: 'bg-subtle',
  idle: 'bg-line-strong',
  warn: 'bg-warn',
  danger: 'bg-danger',
};

const TEXT_CLASSES: Record<StatusTone, string> = {
  success: 'text-ink',
  neutral: 'text-ink',
  idle: 'text-muted',
  warn: 'text-warn-strong',
  danger: 'text-danger-strong',
};

/** Lifecycle state as a colored dot and plain label; no pill chrome. */
export function StatusLabel({
  state,
  label,
  className,
}: {
  state: string | null | undefined;
  label?: string;
  className?: string;
}) {
  const tone = statusTone(state);
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap',
        TEXT_CLASSES[tone],
        className,
      )}
    >
      <span aria-hidden className={cn('h-1.5 w-1.5 shrink-0 rounded-full', DOT_CLASSES[tone])} />
      {label ?? statusLabel(state)}
    </span>
  );
}
