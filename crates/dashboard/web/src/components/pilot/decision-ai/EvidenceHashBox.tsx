import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

export interface EvidenceHashBoxProps {
  hash: string;
  locale: Locale;
}

export function EvidenceHashBox({ hash, locale }: EvidenceHashBoxProps) {
  return (
    <div className="rounded-lg border border-line bg-canvas p-2.5 text-2xs">
      <div className="font-semibold text-ink">
        {t('decision_ai.evidence_hash', undefined, locale)}
      </div>
      <div className="mt-1 font-mono-gamja text-2xs text-ink-2 break-all">{hash}</div>
    </div>
  );
}
