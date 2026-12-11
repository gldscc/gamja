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

/** Lifecycle state as a plain label, optionally without the colored dot for inline metadata. */
export function StatusLabel({
  state,
  label,
  textOnly = false,
  className,
}: {
  state: string | null | undefined;
  label?: string;
  textOnly?: boolean;
  className?: string;
}) {
  const tone = statusTone(state);
  return (
    <span
      className={cn(
        !textOnly && 'inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap',
        TEXT_CLASSES[tone],
        className,
      )}
    >
      {!textOnly && (
        <span aria-hidden className={cn('h-1.5 w-1.5 shrink-0 rounded-full', DOT_CLASSES[tone])} />
      )}
      {label ?? statusLabel(state)}
    </span>
  );
}
