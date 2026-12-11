import { ApiError } from '@/lib/api';
import type {
  AutopilotApprovalCard,
  AutopilotContext,
  CircuitBreakerStatus,
  DecisionPrescription,
} from '@/lib/types';
import type { PilotMessage, PilotWidgetProps } from './pilotTypes';

/** Maximum number of messages retained in a Pilot chat session transcript. */
export const PILOT_TRANSCRIPT_MAX_MESSAGES = 80;

export const DEFAULT_CIRCUIT_BREAKER: CircuitBreakerStatus = {
  count: 0,
  limit: 12,
  remaining: 12,
  tripped: false,
};

/**
 * Append a message to the bounded Pilot transcript, evicting the oldest entries
 * whenever the retained history would exceed `maxMessages`.
 */
export function appendBoundedPilotMessage(
  prev: readonly PilotMessage[],
  next: PilotMessage,
  maxMessages: number = PILOT_TRANSCRIPT_MAX_MESSAGES,
): PilotMessage[] {
  const cap = Math.max(1, Math.floor(maxMessages));
  if (prev.length < cap) {
    return [...prev, next];
  }
  return [...prev.slice(prev.length - cap + 1), next];
}

export function makePilotMessageId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
}

export function formatPilotApiError(
  err: unknown,
  label: string,
  unavailableText: string,
): string {
  return err instanceof ApiError ? `${label} (${err.status}).` : unavailableText;
}

export function buildAnalyzePayload(
  attachedTarget: AutopilotContext | null,
  activeViewLabel: string,
) {
  return attachedTarget
    ? {
        subject: attachedTarget.id,
        kind: attachedTarget.kind,
        severity: 'warning',
        summary: attachedTarget.summary || `On-demand analysis for ${attachedTarget.id}`,
      }
    : {
        severity: 'warning',
        summary: `On-demand cluster decision analysis (${activeViewLabel})`,
      };
}

export function formatAnalyzePrescriptionText(rx: DecisionPrescription): string {
  return `${rx.title} (${rx.prescription_id}) · ${rx.confidence_pct}% · ${rx.status}\n${rx.root_cause}\n${rx.recommended_action}`;
}

export interface PilotPrescriptionSnapshot {
  activePrescriptions: DecisionPrescription[];
  visiblePrescriptions: DecisionPrescription[];
  cardsById: Map<string, AutopilotApprovalCard>;
  extraCards: AutopilotApprovalCard[];
  pendingCards: AutopilotApprovalCard[];
  pendingCount: number;
}

export function derivePrescriptionSnapshot(
  statusPrescriptions: DecisionPrescription[] | undefined,
  livePrescriptions: DecisionPrescription[] | null,
  statusCards: AutopilotApprovalCard[] | undefined,
): PilotPrescriptionSnapshot {
  const rawPrescriptions = livePrescriptions ?? statusPrescriptions ?? [];
  const activePrescriptions = [...rawPrescriptions].sort(
    (a, b) => (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0),
  );
  const visiblePrescriptions = activePrescriptions.slice(0, 6);
  const cards = statusCards ?? [];
  const cardsById = new Map(cards.map((c) => [c.card_id, c]));
  const visibleCardIds = new Set(
    visiblePrescriptions.map((rx) => rx.approval_card_id).filter((id): id is string => Boolean(id)),
  );
  const extraCards = cards.filter((c) => !visibleCardIds.has(c.card_id));

  const pendingCards = cards.filter((c) => c.status === 'pending');
  const pendingCardIds = new Set(pendingCards.map((c) => c.card_id));
  const extraPendingRx = activePrescriptions.filter(
    (rx) =>
      rx.status === 'pending_approval' &&
      (!rx.approval_card_id || !pendingCardIds.has(rx.approval_card_id)),
  ).length;
  const pendingCount = pendingCards.length + extraPendingRx;

  return {
    activePrescriptions,
    visiblePrescriptions,
    cardsById,
    extraCards,
    pendingCards,
    pendingCount,
  };
}

export function deriveSuggestedChips(
  snapshot: PilotPrescriptionSnapshot,
  prescriptionsOpen: boolean,
  attachedTarget: PilotWidgetProps['attachedTarget'],
  suggestedFromServer: string[],
  locale: PilotWidgetProps['locale'],
) {
  const confirmVerb = locale === 'ko' ? '승인' : 'confirm';
  const stripChipLabels = new Set<string>();
  if (prescriptionsOpen) {
    for (const rx of snapshot.visiblePrescriptions) {
      stripChipLabels.add(`Explain ${rx.prescription_id}`);
      if (rx.approval_card_id && rx.status === 'pending_approval') {
        stripChipLabels.add(`${confirmVerb} ${rx.approval_card_id}`);
      }
    }
  }

  const suggestedChips = Array.from(
    new Set([
      ...(attachedTarget ? [`Inspect ${attachedTarget.id}`] : []),
      ...snapshot.pendingCards.slice(0, 2).map((c) => `${confirmVerb} ${c.card_id}`),
      ...snapshot.visiblePrescriptions.slice(0, 1).map((rx) => `Explain ${rx.prescription_id}`),
      ...suggestedFromServer,
      'Diagnose high tail latency',
      'Check durability & scrub status',
    ]),
  ).filter((chip) => !stripChipLabels.has(chip));

  return {
    confirmVerb,
    suggestedChips,
  };
}
