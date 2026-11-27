import { statusLabel, statusTone } from '@/lib/format';
import { cn } from '@/lib/utils';

const TONE_CLASSES = {
  solid: 'bg-[#161616] text-[#fafafa] border-[#161616]',
  neutral: 'bg-[#f3f3f3] text-[#161616] border-[#e7e7e7]',
  outline: 'bg-[#ffffff] text-[#595959] border-[#e7e7e7]',
  danger: 'bg-[#fef2f2] text-[#991b1b] border-[#fecaca]',
  warn: 'bg-[#fffbeb] text-[#92400e] border-[#fde68a]',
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
        'inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap',
        TONE_CLASSES[tone],
        className,
      )}
    >
      {label ?? statusLabel(state)}
    </span>
  );
}
