import { statusLabel, statusTone } from '@/lib/format';
import { cn } from '@/lib/utils';

const TONE_CLASSES = {
  solid: 'bg-ink text-on-ink border-ink',
  neutral: 'bg-soft text-ink border-line',
  outline: 'bg-surface text-muted border-line',
  danger: 'bg-danger-bg text-danger-strong border-danger-line',
  warn: 'bg-warn-bg text-warn-strong border-warn-line',
} as const;

export function StatusPill({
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
        'inline-flex items-center rounded-full border px-2 py-0.5 text-2xs font-medium whitespace-nowrap',
        TONE_CLASSES[tone],
        className,
      )}
    >
      {label ?? statusLabel(state)}
    </span>
  );
}
