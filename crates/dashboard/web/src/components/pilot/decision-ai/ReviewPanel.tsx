import { ShieldAlert, ShieldCheck } from 'lucide-react';
import { t } from '@/lib/i18n';
import type { AutopilotApprovalCard, Locale, Tier2AiReview } from '@/lib/types';
import { cn } from '@/lib/utils';
import { EvidenceHashBox } from './EvidenceHashBox';

function verdictPillClass(decision: string): string {
  if (decision === 'approve') {
    return 'border-[#bbf7d0] bg-[#f0fdf4] text-[#166534]';
  }
  if (decision === 'reject') {
    return 'border-[#fecaca] bg-[#fef2f2] text-[#991b1b]';
  }
  return 'border-[#fde68a] bg-[#fffbeb] text-[#92400e]';
}

export interface ReviewPanelProps {
  review: Tier2AiReview | null;
  card: AutopilotApprovalCard | null;
  locale: Locale;
}

export function ReviewPanel({ review, card, locale }: ReviewPanelProps) {
  if (!review) {
    return (
      <div className="space-y-3">
        <div className="rounded-lg border border-[#fde68a] bg-[#fffbeb] p-3 text-xs text-[#92400e]">
          <div className="flex items-center gap-1.5 font-semibold">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
            <span>{t('decision_ai.review_section', undefined, locale)}</span>
          </div>
          <p className="mt-1">{t('decision_ai.no_review', undefined, locale)}</p>
        </div>
        {(card?.decided_by || card?.decision_reason) && (
          <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs space-y-1">
            {card.decided_by && (
              <div>
                <span className="text-[#595959]">{t('decision_ai.actor', undefined, locale)}: </span>
                <span className="font-mono-gamja text-[#161616]">{card.decided_by}</span>
              </div>
            )}
            {card.decision_reason && (
              <div>
                <span className="text-[#595959]">
                  {t('decision_ai.reasoning', undefined, locale)}:{' '}
                </span>
                <span className="text-[#161616]">{card.decision_reason}</span>
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 font-semibold text-[#161616]">
            <ShieldCheck className="h-4 w-4 text-[#161616]" />
            <span>{t('decision_ai.verdict', undefined, locale)}</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span
              className={cn(
                'rounded-full border px-2 py-0.5 font-mono-gamja text-[11px] font-semibold',
                verdictPillClass(review.decision),
              )}
            >
              {review.decision}
            </span>
            <span className="rounded-full border border-[#e7e7e7] bg-[#fafafa] px-2 py-0.5 font-mono-gamja text-[11px] font-semibold text-[#161616] tabular-nums">
              {`${t('decision_ai.confidence', undefined, locale)} ${review.confidence_pct}%`}
            </span>
          </div>
        </div>

        <dl className="space-y-1.5 border-t border-[#efefef] pt-2">
          <div>
            <dt className="text-[11px] text-[#595959]">
              {t('decision_ai.actor', undefined, locale)}
            </dt>
            <dd className="font-mono-gamja text-[11px] text-[#161616] break-all">{review.actor}</dd>
          </div>
          <div>
            <dt className="text-[11px] text-[#595959]">
              {t('decision_ai.model', undefined, locale)}
            </dt>
            <dd className="font-mono-gamja text-[11px] text-[#161616]">{review.model}</dd>
          </div>
          {review.fallback_reason && (
            <div>
              <dt className="text-[11px] text-[#92400e]">
                {t('decision_ai.fallback_reason', undefined, locale)}
              </dt>
              <dd className="mt-0.5 rounded border border-[#fde68a] bg-[#fffbeb] px-2 py-1 font-mono-gamja text-[11px] text-[#92400e]">
                {review.fallback_reason}
              </dd>
            </div>
          )}
        </dl>
      </div>

      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
        <div className="mb-1.5 font-semibold text-[#161616]">
          {t('decision_ai.reasoning', undefined, locale)}
        </div>
        <p className="leading-relaxed text-[#161616] whitespace-pre-wrap">{review.reasoning}</p>
      </div>

      {review.risk_checks.length > 0 && (
        <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
          <div className="mb-1.5 font-semibold text-[#161616]">
            {t('decision_ai.risk_checks', undefined, locale)}
          </div>
          <ul className="space-y-1">
            {review.risk_checks.map((chk, idx) => (
              <li
                key={`${idx}-${chk.slice(0, 20)}`}
                className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1 text-[11px] text-[#3a3a3a]"
              >
                {chk}
              </li>
            ))}
          </ul>
        </div>
      )}

      {review.evidence_hash && <EvidenceHashBox hash={review.evidence_hash} locale={locale} />}
    </div>
  );
}
