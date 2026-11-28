import * as React from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { Button } from '@/components/ui/button';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { ApiError, approveAutopilotCard, rejectAutopilotCard } from '@/lib/api';
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  DecisionPrescription,
  Locale,
  Tier2AiReview,
  Tier2EvidenceDossier,
} from '@/lib/types';
import { cn } from '@/lib/utils';

export interface DecisionAiCardDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  card: AutopilotApprovalCard | null;
  prescription: DecisionPrescription | null;
  locale: Locale;
  csrfToken: string;
  onAfterDecision?: () => void;
}

function verdictPillClass(decision: string): string {
  if (decision === 'approve') {
    return 'border-[#bbf7d0] bg-[#f0fdf4] text-[#166534]';
  }
  if (decision === 'reject') {
    return 'border-[#fecaca] bg-[#fef2f2] text-[#991b1b]';
  }
  return 'border-[#fde68a] bg-[#fffbeb] text-[#92400e]';
}

function DossierPanel({
  dossier,
  locale,
}: {
  dossier: Tier2EvidenceDossier | null;
  locale: Locale;
}) {
  if (!dossier) {
    return (
      <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 text-xs text-[#595959]">
        {t('decision_ai.no_dossier', undefined, locale)}
      </div>
    );
  }

  const cs = dossier.cluster_summary;
  const tm = dossier.target_metrics;

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
        <div className="mb-2 font-semibold text-[#161616]">
          {t('decision_ai.cluster_summary', undefined, locale)}
        </div>
        <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5">
          <div>
            <dt className="text-[11px] text-[#595959]">Cluster</dt>
            <dd className="font-mono-gamja text-[#161616]">{cs.cluster_id || '-'}</dd>
          </div>
          <div>
            <dt className="text-[11px] text-[#595959]">Term / Rev / Quorum</dt>
            <dd className="font-mono-gamja text-[#161616] tabular-nums">
              {`T${cs.term} / R${cs.revision} / Q${cs.quorum_size}`}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-[#595959]">Nodes</dt>
            <dd className="font-mono-gamja text-[#161616] tabular-nums">
              {`${cs.healthy_nodes}/${cs.total_nodes} healthy (${cs.degraded_nodes} degraded)`}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-[#595959]">Groups</dt>
            <dd className="font-mono-gamja text-[#161616]">{cs.groups_summary || '-'}</dd>
          </div>
        </dl>
        {cs.agents_summary && (
          <div className="mt-2 border-t border-[#efefef] pt-1.5 font-mono-gamja text-[11px] text-[#595959]">
            {cs.agents_summary}
          </div>
        )}
      </div>

      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
        <div className="mb-2 flex items-center justify-between gap-2">
          <span className="font-semibold text-[#161616]">
            {t('decision_ai.target_metrics', undefined, locale)}
          </span>
          <span className="font-mono-gamja text-[11px] text-[#595959]">{tm.target_id}</span>
        </div>
        <div className="grid grid-cols-3 gap-2 font-mono-gamja text-[11px] tabular-nums">
          <div className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1">
            <div className="text-[10px] text-[#595959]">Disk</div>
            <div className="font-semibold text-[#161616]">{tm.disk_pressure_pct}%</div>
          </div>
          <div className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1">
            <div className="text-[10px] text-[#595959]">Mem</div>
            <div className="font-semibold text-[#161616]">{tm.mem_pressure_pct}%</div>
          </div>
          <div className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1">
            <div className="text-[10px] text-[#595959]">p99</div>
            <div className="font-semibold text-[#161616]">{tm.p99_ms} ms</div>
          </div>
          <div className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1">
            <div className="text-[10px] text-[#595959]">Repl Lag</div>
            <div className="font-semibold text-[#161616]">{tm.repl_lag}</div>
          </div>
          <div className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1">
            <div className="text-[10px] text-[#595959]">Scrub</div>
            <div className="font-semibold text-[#161616]">{tm.scrub_pct}%</div>
          </div>
          <div className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1">
            <div className="text-[10px] text-[#595959]">Sub-Quorum</div>
            <div className="font-semibold text-[#161616]">
              {tm.features?.sub_quorum_groups ?? 0}
            </div>
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
        <div className="mb-1.5 flex items-center justify-between gap-2">
          <span className="font-semibold text-[#161616]">
            {t('decision_ai.maintenance', undefined, locale)}
          </span>
          <span
            className={cn(
              'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-medium',
              dossier.maintenance.conflict_detected
                ? 'border-[#fde68a] bg-[#fffbeb] text-[#92400e]'
                : 'border-[#bbf7d0] bg-[#f0fdf4] text-[#166534]',
            )}
          >
            {dossier.maintenance.conflict_detected ? (
              <AlertTriangle className="h-3 w-3" />
            ) : (
              <CheckCircle2 className="h-3 w-3" />
            )}
            <span>
              {dossier.maintenance.conflict_detected
                ? t('decision_ai.maintenance_conflict', undefined, locale)
                : t('decision_ai.maintenance_clear', undefined, locale)}
            </span>
          </span>
        </div>
        {dossier.maintenance.in_flight.length > 0 && (
          <div className="flex flex-wrap gap-1 pt-1">
            {dossier.maintenance.in_flight.map((item) => (
              <span
                key={item}
                className="rounded border border-[#e7e7e7] bg-[#fafafa] px-1.5 py-0.5 font-mono-gamja text-[10px] text-[#3a3a3a]"
              >
                {item}
              </span>
            ))}
          </div>
        )}
        {dossier.maintenance.conflict_detail && (
          <p className="mt-1.5 text-[11px] text-[#92400e]">{dossier.maintenance.conflict_detail}</p>
        )}
      </div>

      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs space-y-2">
        <div>
          <div className="text-[11px] font-semibold text-[#161616]">
            {t('decision_ai.blast_radius', undefined, locale)}
          </div>
          <p className="mt-0.5 text-[#3a3a3a]">{dossier.blast_radius}</p>
        </div>
        <div>
          <div className="text-[11px] font-semibold text-[#161616]">
            {t('decision_ai.rollback_plan', undefined, locale)}
          </div>
          <p className="mt-0.5 text-[#3a3a3a]">{dossier.rollback_plan}</p>
        </div>
        {dossier.preflight_results.length > 0 && (
          <div>
            <div className="text-[11px] font-semibold text-[#161616]">
              {t('decision_ai.preflight', undefined, locale)}
            </div>
            <ul className="mt-1 space-y-1 font-mono-gamja text-[11px] text-[#3a3a3a]">
              {dossier.preflight_results.map((item, idx) => (
                <li
                  key={`${idx}-${item.slice(0, 24)}`}
                  className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1 break-all"
                >
                  {item}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {dossier.recent_events.length > 0 && (
        <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
          <div className="mb-2 font-semibold text-[#161616]">
            {t('decision_ai.recent_events', undefined, locale)}
          </div>
          <ul className="space-y-1.5">
            {dossier.recent_events.map((ev, idx) => (
              <li
                key={`${ev.time_ms}-${idx}`}
                className="rounded border border-[#efefef] bg-[#fafafa] px-2.5 py-1.5"
              >
                <div className="flex items-center justify-between gap-2 font-mono-gamja text-[10px] text-[#595959]">
                  <span>{`${ev.event_type} (${ev.subject})`}</span>
                  <span>{utcTimestamp(ev.time_ms)}</span>
                </div>
                <div className="mt-0.5 text-[11px] text-[#161616]">{ev.summary}</div>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-2.5 text-[11px]">
        <div className="font-semibold text-[#161616]">
          {t('decision_ai.evidence_hash', undefined, locale)}
        </div>
        <div className="mt-1 font-mono-gamja text-[11px] text-[#3a3a3a] break-all">
          {dossier.evidence_hash}
        </div>
      </div>
    </div>
  );
}

function ReviewPanel({
  review,
  card,
  locale,
}: {
  review: Tier2AiReview | null;
  card: AutopilotApprovalCard | null;
  locale: Locale;
}) {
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
            <dd className="font-mono-gamja text-[11px] text-[#161616] break-all">
              {review.actor}
            </dd>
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

      {review.evidence_hash && (
        <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-2.5 text-[11px]">
          <div className="font-semibold text-[#161616]">
            {t('decision_ai.evidence_hash', undefined, locale)}
          </div>
          <div className="mt-1 font-mono-gamja text-[11px] text-[#3a3a3a] break-all">
            {review.evidence_hash}
          </div>
        </div>
      )}
    </div>
  );
}

export function DecisionAiCardDrawer({
  open,
  onOpenChange,
  card,
  prescription,
  locale,
  csrfToken,
  onAfterDecision,
}: DecisionAiCardDrawerProps) {
  const [busy, setBusy] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState('');

  React.useEffect(() => {
    setErrorMsg('');
  }, [open, card?.card_id, prescription?.prescription_id]);

  const dossier = card?.dossier ?? prescription?.dossier ?? null;
  const review = card?.ai_review ?? prescription?.ai_review ?? null;
  const cardId = card?.card_id ?? prescription?.approval_card_id ?? null;
  const status = card?.status ?? prescription?.status ?? 'pending_approval';
  const isPending = status === 'pending' || status === 'pending_approval';
  const titleText = prescription?.title ?? card?.action_name ?? 'Decision AI Tier-2 Card';

  async function handleApprove() {
    if (!cardId || busy) return;
    setBusy(true);
    setErrorMsg('');
    try {
      await approveAutopilotCard(cardId, csrfToken);
      onAfterDecision?.();
      onOpenChange(false);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? `Approve failed (${err.status})` : 'Approve failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleReject() {
    if (!cardId || busy) return;
    setBusy(true);
    setErrorMsg('');
    try {
      await rejectAutopilotCard(cardId, 'Rejected by administrator via Decision AI inspector', csrfToken);
      onAfterDecision?.();
      onOpenChange(false);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? `Reject failed (${err.status})` : 'Reject failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full max-w-4xl">
        <SheetHeader>
          <div className="flex flex-wrap items-center gap-2">
            <SheetTitle>{t('decision_ai.drawer_title', undefined, locale)}</SheetTitle>
            <StatusPill state={status} />
            {cardId && (
              <span className="rounded border border-[#e7e7e7] bg-[#fafafa] px-2 py-0.5 font-mono-gamja text-[11px] text-[#3a3a3a]">
                {cardId}
              </span>
            )}
          </div>
          <SheetDescription>
            {`${titleText} (${t('decision_ai.drawer_desc', undefined, locale)})`}
          </SheetDescription>
        </SheetHeader>

        <SheetBody>
          {errorMsg && (
            <div className="mb-3 rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
              {errorMsg}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <section aria-label={t('decision_ai.dossier_section', undefined, locale)} className="space-y-2">
              <h3 className="text-xs font-semibold tracking-wide text-[#595959] uppercase">
                {t('decision_ai.dossier_section', undefined, locale)}
              </h3>
              <DossierPanel dossier={dossier} locale={locale} />
            </section>

            <section aria-label={t('decision_ai.review_section', undefined, locale)} className="space-y-2">
              <h3 className="text-xs font-semibold tracking-wide text-[#595959] uppercase">
                {t('decision_ai.review_section', undefined, locale)}
              </h3>
              <ReviewPanel review={review} card={card} locale={locale} />
            </section>
          </div>
        </SheetBody>

        {cardId && isPending && (
          <SheetFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => void handleReject()}
            >
              {t('decision_ai.reject_card', undefined, locale)}
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={() => void handleApprove()}
            >
              {t('decision_ai.approve_card', undefined, locale)}
            </Button>
          </SheetFooter>
        )}
      </SheetContent>
    </Sheet>
  );
}
