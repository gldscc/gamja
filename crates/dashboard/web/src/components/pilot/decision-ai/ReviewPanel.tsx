import { ShieldAlert, ShieldCheck, UserCheck } from 'lucide-react';
import { t } from '@/lib/i18n';
import type { AutopilotApprovalCard, Locale, Tier2AiReview } from '@/lib/types';
import { cn } from '@/lib/utils';
import { EvidenceHashBox } from './EvidenceHashBox';

function verdictTextClass(decision: string): string {
  if (decision === 'approve') return 'text-success-strong';
  if (decision === 'reject') return 'text-danger-strong';
  return 'text-warn-strong';
}

export interface ReviewPanelProps {
  review: Tier2AiReview | null;
  card: AutopilotApprovalCard | null;
  locale: Locale;
}

export function ReviewPanel({ review, card, locale }: ReviewPanelProps) {
  const decidedBy = card?.decided_by?.trim() || null;
  const decisionReason = card?.decision_reason?.trim() || null;
  const hasRecordedDecision = Boolean(decidedBy || decisionReason);

  return (
    <div className="space-y-3">
      {!review ? (
        <div className="rounded-lg border border-warn-line bg-warn-bg p-3 text-xs text-warn-strong">
          <div className="flex items-center gap-1.5 font-semibold">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
            <span>{t('decision_ai.review_section', undefined, locale)}</span>
          </div>
          <p className="mt-1">{t('decision_ai.no_review', undefined, locale)}</p>
        </div>
      ) : (
        <>
          <div className="rounded-lg border border-line bg-surface p-3 text-xs space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-ink">
                <ShieldCheck className="h-4 w-4 text-ink" />
                <span>{t('decision_ai.verdict', undefined, locale)}</span>
              </div>
              <div className="flex items-baseline gap-2 text-xs">
                <span className={cn('font-semibold capitalize', verdictTextClass(review.decision))}>
                  {review.decision}
                </span>
                <span className="text-muted tabular-nums">
                  {`${t('decision_ai.confidence', undefined, locale)} ${review.confidence_pct}%`}
                </span>
              </div>
            </div>

            <dl className="space-y-1.5 border-t border-line-soft pt-2">
              <div>
                <dt className="text-2xs text-muted">
                  {t('decision_ai.actor', undefined, locale)}
                </dt>
                <dd className="font-code text-2xs text-ink break-all">{review.actor}</dd>
              </div>
              <div>
                <dt className="text-2xs text-muted">
                  {t('decision_ai.model', undefined, locale)}
                </dt>
                <dd className="font-code text-2xs text-ink">{review.model}</dd>
              </div>
              {review.fallback_reason && (
                <div>
                  <dt className="text-2xs text-warn-strong">
                    {t('decision_ai.fallback_reason', undefined, locale)}
                  </dt>
                  <dd className="mt-0.5 text-2xs text-warn-strong">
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
        </>
      )}

      {hasRecordedDecision && (
        <section
          aria-label={t('decision_ai.recorded_decision', undefined, locale)}
          className="rounded-lg border border-line bg-surface p-3 text-xs space-y-2"
        >
          <div className="flex items-center gap-1.5 font-semibold text-ink">
            <UserCheck className="h-3.5 w-3.5 shrink-0 text-ink" />
            <span>{t('decision_ai.recorded_decision', undefined, locale)}</span>
          </div>
          <dl className="space-y-1.5 border-t border-line-soft pt-2">
            {decidedBy && (
              <div>
                <dt className="text-2xs text-muted">
                  {t('decision_ai.decided_by', undefined, locale)}
                </dt>
                <dd className="font-code text-2xs text-ink break-all">{decidedBy}</dd>
              </div>
            )}
            {decisionReason && (
              <div>
                <dt className="text-2xs text-muted">
                  {t('decision_ai.decision_reason', undefined, locale)}
                </dt>
                <dd className="mt-0.5 leading-relaxed text-ink whitespace-pre-wrap">
                  {decisionReason}
                </dd>
              </div>
            )}
          </dl>
        </section>
      )}
    </div>
  );
}
