import { ChevronDown, ChevronUp, FileSearch } from 'lucide-react';
import { t } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  DecisionPrescription,
  Locale,
} from '@/lib/types';
import { cn } from '@/lib/utils';
import { formatTierLabel, prescriptionStatusClass } from './pilotTypes';

interface PilotPrescriptionsSectionProps {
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

export function PilotPrescriptionsSection({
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
}: PilotPrescriptionsSectionProps) {
  return (
    <div className="shrink-0 border-b border-[#e7e7e7] bg-[#fafafa]">
      <button
        type="button"
        onClick={onToggleOpen}
        aria-expanded={open}
        className="flex w-full items-center justify-between px-3 py-1.5 text-left text-[11px] font-semibold text-[#161616] transition-gamja-fast hover:bg-[#f3f3f3]"
      >
        <span className="flex items-center gap-1.5">
          <span>{t('autopilot.prescriptions', undefined, locale)}</span>
          <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full border border-[#e7e7e7] bg-[#ffffff] px-1 font-mono-gamja text-[10px] font-medium text-[#595959] tabular-nums">
            {totalCount}
          </span>
        </span>
        {open ? (
          <ChevronUp className="h-3.5 w-3.5 text-[#595959]" />
        ) : (
          <ChevronDown className="h-3.5 w-3.5 text-[#595959]" />
        )}
      </button>

      {open && (
        <div className="max-h-36 space-y-1.5 overflow-y-auto px-3 pb-2.5">
          {visiblePrescriptions.length === 0 && extraCards.length === 0 ? (
            <p className="rounded-md border border-[#e7e7e7] bg-[#ffffff] px-2.5 py-1.5 text-[11px] text-[#595959]">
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
                    className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-2.5 py-2 text-[11px]"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="min-w-0 truncate font-medium text-[#161616]">
                        {rx.title}
                      </span>
                      <span className="shrink-0 font-mono-gamja text-[10px] font-semibold text-[#161616] tabular-nums">
                        {rx.confidence_pct}%
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1 font-mono-gamja text-[10px] text-[#595959]">
                      <span className="rounded border border-[#e7e7e7] bg-[#fafafa] px-1.5 py-0.5">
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
                        <span className="rounded border border-[#d4d4d4] bg-[#fafafa] px-1.5 py-0.5 text-[#161616]">
                          {`${t('decision_ai.brand', undefined, locale)}: ${review.decision} (${review.confidence_pct}%)`}
                        </span>
                      )}
                      {review?.fallback_reason && (
                        <span className="rounded border border-[#fde68a] bg-[#fffbeb] px-1.5 py-0.5 text-[#92400e]">
                          {review.fallback_reason}
                        </span>
                      )}
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      <button
                        type="button"
                        disabled={disabled}
                        onClick={() => onSendPrompt(`Explain ${rx.prescription_id}`)}
                        className="rounded-full border border-[#e7e7e7] bg-[#fafafa] px-2 py-0.5 text-[10px] font-medium text-[#161616] transition-gamja-fast hover:border-[#d4d4d4] hover:bg-[#f3f3f3] disabled:opacity-50"
                      >
                        {`Explain ${rx.prescription_id}`}
                      </button>
                      {rx.approval_card_id && rx.status === 'pending_approval' && (
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => onSendPrompt(`${confirmVerb} ${rx.approval_card_id}`)}
                          className="rounded-full border border-[#161616] bg-[#161616] px-2 py-0.5 text-[10px] font-medium text-[#f5f5f5] transition-gamja-fast hover:bg-[#2c2c2c] disabled:opacity-50"
                        >
                          {`${confirmVerb} ${rx.approval_card_id}`}
                        </button>
                      )}
                      {canInspect && (
                        <button
                          type="button"
                          onClick={() => onInspect(matchedCard, rx)}
                          className="inline-flex items-center gap-1 rounded-full border border-[#d4d4d4] bg-[#ffffff] px-2 py-0.5 text-[10px] font-medium text-[#161616] transition-gamja-fast hover:bg-[#f3f3f3]"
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
                  className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-2.5 py-2 text-[11px]"
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="min-w-0 truncate font-medium text-[#161616]">
                      {card.action_name}
                    </span>
                    <span className="shrink-0 font-mono-gamja text-[10px] text-[#595959]">
                      {card.card_id}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-1 font-mono-gamja text-[10px] text-[#595959]">
                    <span
                      className={cn(
                        'rounded border px-1.5 py-0.5',
                        prescriptionStatusClass(card.status),
                      )}
                    >
                      {card.status}
                    </span>
                    {card.ai_review && (
                      <span className="rounded border border-[#d4d4d4] bg-[#fafafa] px-1.5 py-0.5 text-[#161616]">
                        {`${t('decision_ai.brand', undefined, locale)}: ${card.ai_review.decision} (${card.ai_review.confidence_pct}%)`}
                      </span>
                    )}
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => onInspect(card, null)}
                      className="inline-flex items-center gap-1 rounded-full border border-[#d4d4d4] bg-[#ffffff] px-2 py-0.5 text-[10px] font-medium text-[#161616] transition-gamja-fast hover:bg-[#f3f3f3]"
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
