import { ChevronDown, ChevronUp, FileSearch } from 'lucide-react';
import { t } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  DecisionPrescription,
  Locale,
} from '@/lib/types';
import { cn } from '@/lib/utils';
import { formatTierLabel, prescriptionStatusClass } from './pilotTypes';

interface PrescriptionsSectionProps {
  open: boolean;
  totalCount: number;
  visiblePrescriptions: DecisionPrescription[];
  extraCards: AutopilotApprovalCard[];
  cardsById: Map<string, AutopilotApprovalCard>;
  confirmVerb: string;
  disabled: boolean;
  locale: Locale;
  onToggleOpen: () => void;
  onSendPrompt: (text: string) => void;
  onInspect: (card: AutopilotApprovalCard | null, rx: DecisionPrescription | null) => void;
}

export function PrescriptionsSection({
  open,
  totalCount,
  visiblePrescriptions,
  extraCards,
  cardsById,
  confirmVerb,
  disabled,
  locale,
  onToggleOpen,
  onSendPrompt,
  onInspect,
}: PrescriptionsSectionProps) {
  return (
    <div className="shrink-0 border-b border-line bg-canvas">
      <button
        type="button"
        onClick={onToggleOpen}
        aria-expanded={open}
        className="flex w-full items-center justify-between px-3 py-1.5 text-left text-2xs font-semibold text-ink transition-gamja-fast hover:bg-soft"
      >
        <span className="flex items-center gap-1.5">
          <span>{t('autopilot.prescriptions', undefined, locale)}</span>
          <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full border border-line bg-surface px-1 font-mono-gamja text-2xs font-medium text-muted tabular-nums">
            {totalCount}
          </span>
        </span>
        {open ? (
          <ChevronUp className="h-3.5 w-3.5 text-muted" />
        ) : (
          <ChevronDown className="h-3.5 w-3.5 text-muted" />
        )}
      </button>

      {open && (
        <div className="max-h-36 space-y-1.5 overflow-y-auto px-3 pb-2.5">
          {visiblePrescriptions.length === 0 && extraCards.length === 0 ? (
            <p className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-2xs text-muted">
              {t('autopilot.no_prescriptions', undefined, locale)}
            </p>
          ) : (
            <>
              {visiblePrescriptions.map((rx) => {
                const matchedCard = rx.approval_card_id
                  ? (cardsById.get(rx.approval_card_id) ?? null)
                  : null;
                const review = rx.ai_review ?? matchedCard?.ai_review ?? null;
                const dossier = rx.dossier ?? matchedCard?.dossier ?? null;
                const canInspect = Boolean(
                  dossier ||
                    review ||
                    rx.tier === 'tier2_human_approval_required' ||
                    rx.approval_card_id,
                );
                return (
                  <div
                    key={rx.prescription_id}
                    className="rounded-lg border border-line bg-surface px-2.5 py-2 text-2xs"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="min-w-0 truncate font-medium text-ink">
                        {rx.title}
                      </span>
                      <span className="shrink-0 font-mono-gamja text-2xs font-semibold text-ink tabular-nums">
                        {rx.confidence_pct}%
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1 font-mono-gamja text-2xs text-muted">
                      <span className="rounded border border-line bg-canvas px-1.5 py-0.5">
                        {formatTierLabel(rx.tier)}
                      </span>
                      <span
                        className={cn(
                          'rounded border px-1.5 py-0.5',
                          prescriptionStatusClass(rx.status),
                        )}
                      >
                        {rx.status}
                      </span>
                      <span>{rx.prescription_id}</span>
                      {rx.approval_card_id && <span>{rx.approval_card_id}</span>}
                      {review && (
                        <span className="rounded border border-line-strong bg-canvas px-1.5 py-0.5 text-ink">
                          {`${t('decision_ai.brand', undefined, locale)}: ${review.decision} (${review.confidence_pct}%)`}
                        </span>
                      )}
                      {review?.fallback_reason && (
                        <span className="rounded border border-warn-line bg-warn-bg px-1.5 py-0.5 text-warn-strong">
                          {review.fallback_reason}
                        </span>
                      )}
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      <button
                        type="button"
                        disabled={disabled}
                        onClick={() => onSendPrompt(`Explain ${rx.prescription_id}`)}
                        className="rounded-full border border-line bg-canvas px-2 py-0.5 text-2xs font-medium text-ink transition-gamja-fast hover:border-line-strong hover:bg-soft disabled:opacity-50"
                      >
                        {`Explain ${rx.prescription_id}`}
                      </button>
                      {rx.approval_card_id && rx.status === 'pending_approval' && (
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => onSendPrompt(`${confirmVerb} ${rx.approval_card_id}`)}
                          className="rounded-full border border-ink bg-ink px-2 py-0.5 text-2xs font-medium text-rail-ink transition-gamja-fast hover:bg-rail-hover disabled:opacity-50"
                        >
                          {`${confirmVerb} ${rx.approval_card_id}`}
                        </button>
                      )}
                      {canInspect && (
                        <button
                          type="button"
                          onClick={() => onInspect(matchedCard, rx)}
                          className="inline-flex items-center gap-1 rounded-full border border-line-strong bg-surface px-2 py-0.5 text-2xs font-medium text-ink transition-gamja-fast hover:bg-soft"
                        >
                          <FileSearch className="h-2.5 w-2.5" />
                          <span>{t('decision_ai.inspect_dossier', undefined, locale)}</span>
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
              {extraCards.map((card) => (
                <div
                  key={card.card_id}
                  className="rounded-lg border border-line bg-surface px-2.5 py-2 text-2xs"
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="min-w-0 truncate font-medium text-ink">
                      {card.action_name}
                    </span>
                    <span className="shrink-0 font-mono-gamja text-2xs text-muted">
                      {card.card_id}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-1 font-mono-gamja text-2xs text-muted">
                    <span
                      className={cn(
                        'rounded border px-1.5 py-0.5',
                        prescriptionStatusClass(card.status),
                      )}
                    >
                      {card.status}
                    </span>
                    {card.ai_review && (
                      <span className="rounded border border-line-strong bg-canvas px-1.5 py-0.5 text-ink">
                        {`${t('decision_ai.brand', undefined, locale)}: ${card.ai_review.decision} (${card.ai_review.confidence_pct}%)`}
                      </span>
                    )}
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => onInspect(card, null)}
                      className="inline-flex items-center gap-1 rounded-full border border-line-strong bg-surface px-2 py-0.5 text-2xs font-medium text-ink transition-gamja-fast hover:bg-soft"
                    >
                      <FileSearch className="h-2.5 w-2.5" />
                      <span>{t('decision_ai.inspect_dossier', undefined, locale)}</span>
                    </button>
                  </div>
                </div>
              ))}
            </>
          )}
        </div>
      )}
    </div>
  );
}
