import { ShieldAlert, ShieldCheck } from 'lucide-react';
import { t } from '@/lib/i18n';
import type { AutopilotApprovalCard, Locale, Tier2AiReview } from '@/lib/types';
import { cn } from '@/lib/utils';
import { EvidenceHashBox } from './EvidenceHashBox';

function verdictPillClass(decision: string): string {
  if (decision === 'approve') {
    return 'border-success-line bg-success-bg text-success-strong';
  }
  if (decision === 'reject') {
    return 'border-danger-line bg-danger-bg text-danger-strong';
  }
  return 'border-warn-line bg-warn-bg text-warn-strong';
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
        <div className="rounded-lg border border-warn-line bg-warn-bg p-3 text-xs text-warn-strong">
          <div className="flex items-center gap-1.5 font-semibold">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
            <span>{t('decision_ai.review_section', undefined, locale)}</span>
          </div>
          <p className="mt-1">{t('decision_ai.no_review', undefined, locale)}</p>
        </div>
        {(card?.decided_by || card?.decision_reason) && (
          <div className="rounded-lg border border-line bg-surface p-3 text-xs space-y-1">
            {card.decided_by && (
              <div>
                <span className="text-muted">{t('decision_ai.actor', undefined, locale)}: </span>
                <span className="font-mono-gamja text-ink">{card.decided_by}</span>
              </div>
            )}
            {card.decision_reason && (
              <div>
                <span className="text-muted">
                  {t('decision_ai.reasoning', undefined, locale)}:{' '}
                </span>
                <span className="text-ink">{card.decision_reason}</span>
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-line bg-surface p-3 text-xs space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 font-semibold text-ink">
            <ShieldCheck className="h-4 w-4 text-ink" />
            <span>{t('decision_ai.verdict', undefined, locale)}</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span
              className={cn(
                'rounded-full border px-2 py-0.5 font-mono-gamja text-2xs font-semibold',
                verdictPillClass(review.decision),
              )}
            >
              {review.decision}
            </span>
            <span className="rounded-full border border-line bg-canvas px-2 py-0.5 font-mono-gamja text-2xs font-semibold text-ink tabular-nums">
              {`${t('decision_ai.confidence', undefined, locale)} ${review.confidence_pct}%`}
            </span>
          </div>
        </div>

        <dl className="space-y-1.5 border-t border-line-soft pt-2">
          <div>
            <dt className="text-2xs text-muted">
              {t('decision_ai.actor', undefined, locale)}
            </dt>
            <dd className="font-mono-gamja text-2xs text-ink break-all">{review.actor}</dd>
          </div>
          <div>
            <dt className="text-2xs text-muted">
              {t('decision_ai.model', undefined, locale)}
            </dt>
            <dd className="font-mono-gamja text-2xs text-ink">{review.model}</dd>
          </div>
          {review.fallback_reason && (
            <div>
              <dt className="text-2xs text-warn-strong">
                {t('decision_ai.fallback_reason', undefined, locale)}
              </dt>
              <dd className="mt-0.5 rounded border border-warn-line bg-warn-bg px-2 py-1 font-mono-gamja text-2xs text-warn-strong">
                {review.fallback_reason}
              </dd>
            </div>
          )}
        </dl>
      </div>

      <div className="rounded-lg border border-line bg-surface p-3 text-xs">
        <div className="mb-1.5 font-semibold text-ink">
          {t('decision_ai.reasoning', undefined, locale)}
        </div>
        <p className="leading-relaxed text-ink whitespace-pre-wrap">{review.reasoning}</p>
      </div>

      {review.risk_checks.length > 0 && (
        <div className="rounded-lg border border-line bg-surface p-3 text-xs">
          <div className="mb-1.5 font-semibold text-ink">
            {t('decision_ai.risk_checks', undefined, locale)}
          </div>
          <ul className="space-y-1">
            {review.risk_checks.map((chk, idx) => (
              <li
                key={`${idx}-${chk.slice(0, 20)}`}
                className="rounded border border-line-soft bg-canvas px-2 py-1 text-2xs text-ink-2"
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
