import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

export interface EvidenceHashBoxProps {
  hash: string;
  locale: Locale;
}

export function EvidenceHashBox({ hash, locale }: EvidenceHashBoxProps) {
  return (
    <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-2.5 text-[11px]">
      <div className="font-semibold text-[#161616]">
        {t('decision_ai.evidence_hash', undefined, locale)}
      </div>
      <div className="mt-1 font-mono-gamja text-[11px] text-[#3a3a3a] break-all">{hash}</div>
    </div>
  );
}
