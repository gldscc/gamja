import * as React from 'react';
import { ChevronDown, ChevronUp, FileSearch, RefreshCw, Send, X } from 'lucide-react';
import type { WorkspaceKind } from '@/components/layout/ConsoleShell';
import { DecisionAiCardDrawer } from '@/components/pilot/DecisionAiCardDrawer';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  ApiError,
  askAutopilot,
  getAutopilotPrescriptions,
  runAutopilotDecide,
  setDecisionAiMode,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  AutopilotContext,
  AutopilotStatus,
  CircuitBreakerStatus,
  DecisionPrescription,
  Locale,
  Tier2ApprovalMode,
} from '@/lib/types';
import { cn } from '@/lib/utils';

export interface PilotMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  model?: string | null;
  escalated?: boolean;
  steps?: number;
  auditSeq?: number | null;
  decisionStatus?: string | null;
}

export interface PilotWidgetProps {
  workspace: WorkspaceKind;
  isAdmin: boolean;
  autopilotStatus: AutopilotStatus | null;
  activeViewLabel: string;
  attachedTarget: AutopilotContext | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onClearAttachedTarget: () => void;
  onAfterAction: () => void;
  csrfToken: string;
  locale: Locale;
}

export function isAutopilotActive(status: AutopilotStatus | null): boolean {
  if (!status || status.enabled === false) return false;
  return Boolean(status.native_decision_enabled || status.configured || status.enabled);
}

function formatTierLabel(tier: string): string {
  if (tier === 'tier0_read_only') return 'Tier 0';
  if (tier === 'tier1_safe_autonomous') return 'Tier 1';
  if (tier === 'tier2_human_approval_required') return 'Tier 2';
  return tier;
}

function normalizeTier2Mode(raw?: string | null): Tier2ApprovalMode {
  if (raw === 'advisory' || raw === 'manual_only' || raw === 'auto_approve') {
    return raw;
  }
  return 'auto_approve';
}

function prescriptionStatusClass(status: string): string {
  if (status === 'pending_approval') {
    return 'border-[#fde68a] bg-[#fffbeb] text-[#92400e]';
  }
  if (
    status === 'rolled_back' ||
    status === 'failed' ||
    status === 'denied_by_policy' ||
    status === 'rejected'
  ) {
    return 'border-[#fecaca] bg-[#fef2f2] text-[#991b1b]';
  }
  if (status === 'executed' || status === 'approved') {
    return 'border-[#d4d4d4] bg-[#f3f3f3] text-[#161616]';
  }
  return 'border-[#e7e7e7] bg-[#fafafa] text-[#595959]';
}

export function PilotWidget({
  workspace,
  isAdmin,
  autopilotStatus,
  activeViewLabel,
  attachedTarget,
  open,
  onOpenChange,
  onClearAttachedTarget,
  onAfterAction,
  csrfToken,
  locale,
}: PilotWidgetProps) {
  const [messages, setMessages] = React.useState<PilotMessage[]>([]);
  const [suggestedFromServer, setSuggestedFromServer] = React.useState<string[]>([]);
  const [livePrescriptions, setLivePrescriptions] = React.useState<DecisionPrescription[] | null>(
    null,
  );
  const [prescriptionsOpen, setPrescriptionsOpen] = React.useState(true);
  const [input, setInput] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [analyzing, setAnalyzing] = React.useState(false);
  const [tier2Mode, setTier2Mode] = React.useState<Tier2ApprovalMode>(() =>
    normalizeTier2Mode(autopilotStatus?.tier2_approval_mode),
  );
  const [breakerStatus, setBreakerStatus] = React.useState<CircuitBreakerStatus | null>(
    () => autopilotStatus?.circuit_breaker ?? null,
  );
  const [modeBusy, setModeBusy] = React.useState(false);
  const [modeError, setModeError] = React.useState('');
  const [drawerOpen, setDrawerOpen] = React.useState(false);
  const [inspectedCard, setInspectedCard] = React.useState<AutopilotApprovalCard | null>(null);
  const [inspectedRx, setInspectedRx] = React.useState<DecisionPrescription | null>(null);
  const scrollEndRef = React.useRef<HTMLDivElement>(null);

  const isConnectedAndConfigured = isAutopilotActive(autopilotStatus);

  React.useEffect(() => {
    setTier2Mode(normalizeTier2Mode(autopilotStatus?.tier2_approval_mode));
  }, [autopilotStatus?.tier2_approval_mode]);

  React.useEffect(() => {
    setBreakerStatus(autopilotStatus?.circuit_breaker ?? null);
  }, [autopilotStatus?.circuit_breaker]);

  React.useEffect(() => {
    scrollEndRef.current?.scrollIntoView?.({ behavior: 'smooth' });
  }, [messages, open]);

  React.useEffect(() => {
    if (!open || workspace !== 'admin' || !isAdmin || !isConnectedAndConfigured) return;
    let canceled = false;
    getAutopilotPrescriptions()
      .then((res) => {
        if (!canceled && Array.isArray(res?.prescriptions)) {
          setLivePrescriptions(res.prescriptions);
        }
      })
      .catch(() => {
        // Keep status-provided prescriptions if endpoint is unavailable.
      });
    return () => {
      canceled = true;
    };
  }, [open, workspace, isAdmin, isConnectedAndConfigured]);

  if (workspace !== 'admin' || !isAdmin || !isConnectedAndConfigured || !autopilotStatus) {
    return null;
  }

  const isLlmEnabled =
    autopilotStatus.llm_enabled !== undefined
      ? autopilotStatus.llm_enabled
      : autopilotStatus.mode !== 'disabled' &&
        autopilotStatus.mode !== 'native_only' &&
        autopilotStatus.mode !== 'native' &&
        Boolean(autopilotStatus.configured);

  const modePillLabel = isLlmEnabled
    ? t('autopilot.mode_hybrid', undefined, locale)
    : t('autopilot.mode_native', undefined, locale);

  const rawPrescriptions = livePrescriptions ?? autopilotStatus.prescriptions ?? [];
  const activePrescriptions = [...rawPrescriptions].sort(
    (a, b) => (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0),
  );
  const visiblePrescriptions = activePrescriptions.slice(0, 6);
  const cardsById = new Map((autopilotStatus.cards ?? []).map((c) => [c.card_id, c]));
  const visibleCardIds = new Set(
    visiblePrescriptions
      .map((rx) => rx.approval_card_id)
      .filter((id): id is string => Boolean(id)),
  );
  const extraCards = (autopilotStatus.cards ?? []).filter((c) => !visibleCardIds.has(c.card_id));

  const effectiveBreaker: CircuitBreakerStatus = breakerStatus ?? {
    count: 0,
    limit: 12,
    remaining: 12,
    tripped: false,
  };

  async function handleTier2ModeChange(nextMode: Tier2ApprovalMode) {
    if (modeBusy || nextMode === tier2Mode) return;
    const prevMode = tier2Mode;
    setTier2Mode(nextMode);
    setModeBusy(true);
    setModeError('');
    try {
      const updated = await setDecisionAiMode(nextMode, csrfToken);
      setTier2Mode(normalizeTier2Mode(updated.tier2_approval_mode));
      if (updated.circuit_breaker) {
        setBreakerStatus(updated.circuit_breaker);
      }
      onAfterAction();
    } catch (err) {
      setTier2Mode(prevMode);
      setModeError(
        err instanceof ApiError
          ? `${t('decision_ai.mode_update_failed', undefined, locale)} (${err.status})`
          : t('decision_ai.mode_update_failed', undefined, locale),
      );
    } finally {
      setModeBusy(false);
    }
  }

  function openInspector(card: AutopilotApprovalCard | null, rx: DecisionPrescription | null) {
    setInspectedCard(card);
    setInspectedRx(rx);
    setDrawerOpen(true);
  }

  const pendingCards = (autopilotStatus.cards ?? []).filter((c) => c.status === 'pending');
  const pendingCardIds = new Set(pendingCards.map((c) => c.card_id));
  const extraPendingRx = activePrescriptions.filter(
    (rx) =>
      rx.status === 'pending_approval' &&
      (!rx.approval_card_id || !pendingCardIds.has(rx.approval_card_id)),
  ).length;
  const pendingCount = pendingCards.length + extraPendingRx;

  const confirmVerb = locale === 'ko' ? '승인' : 'confirm';
  const stripChipLabels = new Set<string>();
  if (prescriptionsOpen) {
    for (const rx of visiblePrescriptions) {
      stripChipLabels.add(`Explain ${rx.prescription_id}`);
      if (rx.approval_card_id && rx.status === 'pending_approval') {
        stripChipLabels.add(`${confirmVerb} ${rx.approval_card_id}`);
      }
    }
  }

  const suggestedChips = Array.from(
    new Set([
      ...(attachedTarget ? [`Inspect ${attachedTarget.id}`] : []),
      ...pendingCards.slice(0, 2).map((c) => `${confirmVerb} ${c.card_id}`),
      ...visiblePrescriptions.slice(0, 1).map((rx) => `Explain ${rx.prescription_id}`),
      ...suggestedFromServer,
      'Diagnose high tail latency',
      'Check durability & scrub status',
    ]),
  ).filter((chip) => !stripChipLabels.has(chip));

  async function sendPrompt(promptText: string) {
    const trimmed = promptText.trim();
    if (!trimmed || busy) return;

    const userMsg: PilotMessage = {
      id: `u-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      role: 'user',
      text: trimmed,
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setBusy(true);

    try {
      const reply = await askAutopilot(trimmed, csrfToken, attachedTarget);
      if (Array.isArray(reply.suggested_prompts)) {
        setSuggestedFromServer(
          reply.suggested_prompts.filter((p) => typeof p === 'string' && p.trim().length > 0),
        );
      }
      const assistantMsg: PilotMessage = {
        id: `a-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        role: 'assistant',
        text: reply.answer || '-',
        model: reply.model_used,
        escalated: reply.escalated_to_deep,
        steps: reply.steps_taken,
        auditSeq: reply.audit_seq ?? null,
        decisionStatus: reply.decision_status ?? null,
      };
      setMessages((prev) => [...prev, assistantMsg]);
      const refreshed = await getAutopilotPrescriptions().catch(() => null);
      if (Array.isArray(refreshed?.prescriptions)) {
        setLivePrescriptions(refreshed.prescriptions);
      }
      onAfterAction();
    } catch (err) {
      const errorText =
        err instanceof ApiError
          ? `Pilot request failed (${err.status}).`
          : 'Pilot request unavailable.';
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          role: 'assistant',
          text: errorText,
        },
      ]);
    } finally {
      setBusy(false);
    }
  }

  async function handleRunAnalyze() {
    if (busy || analyzing) return;
    setAnalyzing(true);
    try {
      const payload = attachedTarget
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
      const evalResult = await runAutopilotDecide(payload, csrfToken);
      const refreshed = await getAutopilotPrescriptions().catch(() => null);
      if (Array.isArray(refreshed?.prescriptions)) {
        setLivePrescriptions(refreshed.prescriptions);
      } else if (evalResult?.prescription) {
        const created = evalResult.prescription;
        setLivePrescriptions((prev) => {
          const base = prev ?? autopilotStatus?.prescriptions ?? [];
          const deduped = base.filter((item) => item.prescription_id !== created.prescription_id);
          return [created, ...deduped];
        });
      }
      if (evalResult?.prescription) {
        const rx = evalResult.prescription;
        setMessages((prev) => [
          ...prev,
          {
            id: `d-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            role: 'assistant',
            text: `${rx.title} (${rx.prescription_id}) · ${rx.confidence_pct}% · ${rx.status}\n${rx.root_cause}\n${rx.recommended_action}`,
            model: 'native-decision-engine',
            auditSeq: rx.audit_seq,
            decisionStatus: rx.status,
          },
        ]);
      }
      setPrescriptionsOpen(true);
      onAfterAction();
    } catch (err) {
      const errorText =
        err instanceof ApiError
          ? `Native decision failed (${err.status}).`
          : 'Native decision unavailable.';
      setMessages((prev) => [
        ...prev,
        {
          id: `de-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          role: 'assistant',
          text: errorText,
        },
      ]);
    } finally {
      setAnalyzing(false);
    }
  }

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void sendPrompt(input);
  }

  if (!open) {
    return (
      <div className="fixed right-4 bottom-4 z-40">
        <button
          type="button"
          onClick={() => onOpenChange(true)}
          aria-label="Open Pilot"
          className="inline-flex h-10 items-center gap-2 rounded-full border border-[#3a3a3a] bg-[#151515] px-4 text-xs font-medium text-[#f5f5f5] shadow-lg transition-gamja hover:bg-[#222222]"
        >
          <img
            src="/console/assets/brand/mark-inverse.svg"
            alt=""
            className="h-4 w-4 shrink-0"
          />
          <span>Pilot</span>
          {pendingCount > 0 && (
            <span className="inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-[#f5f5f5] px-1.5 font-mono-gamja text-[11px] font-semibold text-[#151515] tabular-nums">
              {pendingCount}
            </span>
          )}
        </button>
      </div>
    );
  }

  return (
    <>
      <section
        aria-label={t('autopilot.title', undefined, locale)}
        className="fixed right-3 bottom-3 z-40 flex h-[min(560px,calc(100vh-1.5rem))] w-[min(392px,calc(100vw-1.5rem))] flex-col overflow-hidden rounded-xl border border-[#e7e7e7] bg-[#ffffff] text-[#161616] shadow-2xl"
      >
        <header className="flex shrink-0 items-center justify-between gap-2 border-b border-[#2c2c2c] bg-[#151515] px-3 py-2.5 text-[#f5f5f5]">
          <div className="flex min-w-0 items-center gap-1.5">
            <img
              src="/console/assets/brand/mark-inverse.svg"
              alt=""
              className="h-4 w-4 shrink-0"
            />
            <span className="shrink-0 text-xs font-semibold">Pilot</span>
            <span
              className={cn(
                'shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-medium',
                isLlmEnabled
                  ? 'border-[#3a3a3a] bg-[#222222] text-[#f5f5f5]'
                  : 'border-[#4a4a4a] bg-[#2a2a2a] text-[#e5e5e5]',
              )}
            >
              {modePillLabel}
            </span>
            <span className="max-w-[84px] truncate rounded-full border border-[#3a3a3a] bg-[#222222] px-2 py-0.5 text-[10px] font-medium text-[#d4d4d4]">
              {activeViewLabel}
            </span>
            {attachedTarget && (
              <span className="inline-flex max-w-[108px] items-center gap-1 rounded-full border border-[#3a3a3a] bg-[#2c2c2c] px-2 py-0.5 font-mono-gamja text-[10px] text-[#f5f5f5]">
                <span className="truncate">{attachedTarget.id}</span>
                <button
                  type="button"
                  onClick={onClearAttachedTarget}
                  aria-label="Detach target"
                  className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full text-[#b3b3b3] hover:text-[#f5f5f5]"
                >
                  <X className="h-2.5 w-2.5" />
                </button>
              </span>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-1">
            <button
              type="button"
              disabled={busy || analyzing}
              onClick={() => void handleRunAnalyze()}
              title={t('autopilot.run_native_decision', undefined, locale)}
              className="inline-flex h-7 items-center gap-1 rounded-md border border-[#3a3a3a] bg-[#222222] px-2 text-[11px] font-medium text-[#f5f5f5] transition-gamja-fast hover:bg-[#2c2c2c] disabled:opacity-50"
            >
              <RefreshCw className={cn('h-3 w-3', analyzing && 'animate-spin')} />
              <span>
                {analyzing
                  ? t('autopilot.analyzing', undefined, locale)
                  : t('autopilot.analyze', undefined, locale)}
              </span>
            </button>
            <button
              type="button"
              onClick={() => onOpenChange(false)}
              aria-label="Close Pilot"
              className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[#b3b3b3] transition-gamja-fast hover:bg-[#222222] hover:text-[#f5f5f5]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </header>

        <div className="shrink-0 border-b border-[#e7e7e7] bg-[#f5f5f5] px-3 py-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <span className="text-[10px] font-semibold tracking-wide text-[#595959] uppercase">
                {t('decision_ai.brand', undefined, locale)}
              </span>
              <div className="w-[118px]">
                <Select
                  value={tier2Mode}
                  disabled={modeBusy}
                  onValueChange={(value) => void handleTier2ModeChange(value as Tier2ApprovalMode)}
                >
                  <SelectTrigger
                    size="sm"
                    aria-label={t('decision_ai.tier2_mode', undefined, locale)}
                    className="h-6 px-2 text-[11px]"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto_approve">
                      {t('decision_ai.mode_auto_approve', undefined, locale)}
                    </SelectItem>
                    <SelectItem value="advisory">
                      {t('decision_ai.mode_advisory', undefined, locale)}
                    </SelectItem>
                    <SelectItem value="manual_only">
                      {t('decision_ai.mode_manual_only', undefined, locale)}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <span
              aria-label={t('decision_ai.breaker_label', undefined, locale)}
              className={cn(
                'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono-gamja text-[10px] font-medium tabular-nums',
                effectiveBreaker.tripped
                  ? 'border-[#fecaca] bg-[#fef2f2] text-[#991b1b]'
                  : 'border-[#e7e7e7] bg-[#ffffff] text-[#3a3a3a]',
              )}
            >
              <span>{t('decision_ai.breaker_label', undefined, locale)}</span>
              <span>{`${effectiveBreaker.count} / ${effectiveBreaker.limit}`}</span>
            </span>
          </div>
          {modeError && (
            <div className="mt-1 text-[10px] text-[#991b1b]">{modeError}</div>
          )}
        </div>

        <div className="shrink-0 border-b border-[#e7e7e7] bg-[#fafafa]">
          <button
            type="button"
            onClick={() => setPrescriptionsOpen((prev) => !prev)}
            aria-expanded={prescriptionsOpen}
            className="flex w-full items-center justify-between px-3 py-1.5 text-left text-[11px] font-semibold text-[#161616] transition-gamja-fast hover:bg-[#f3f3f3]"
          >
            <span className="flex items-center gap-1.5">
              <span>{t('autopilot.prescriptions', undefined, locale)}</span>
              <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full border border-[#e7e7e7] bg-[#ffffff] px-1 font-mono-gamja text-[10px] font-medium text-[#595959] tabular-nums">
                {activePrescriptions.length}
              </span>
            </span>
            {prescriptionsOpen ? (
              <ChevronUp className="h-3.5 w-3.5 text-[#595959]" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5 text-[#595959]" />
            )}
          </button>

          {prescriptionsOpen && (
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
                            disabled={busy || analyzing}
                            onClick={() => void sendPrompt(`Explain ${rx.prescription_id}`)}
                            className="rounded-full border border-[#e7e7e7] bg-[#fafafa] px-2 py-0.5 text-[10px] font-medium text-[#161616] transition-gamja-fast hover:border-[#d4d4d4] hover:bg-[#f3f3f3] disabled:opacity-50"
                          >
                            {`Explain ${rx.prescription_id}`}
                          </button>
                          {rx.approval_card_id && rx.status === 'pending_approval' && (
                            <button
                              type="button"
                              disabled={busy || analyzing}
                              onClick={() =>
                                void sendPrompt(`${confirmVerb} ${rx.approval_card_id}`)
                              }
                              className="rounded-full border border-[#161616] bg-[#161616] px-2 py-0.5 text-[10px] font-medium text-[#f5f5f5] transition-gamja-fast hover:bg-[#2c2c2c] disabled:opacity-50"
                            >
                              {`${confirmVerb} ${rx.approval_card_id}`}
                            </button>
                          )}
                          {canInspect && (
                            <button
                              type="button"
                              onClick={() => openInspector(matchedCard, rx)}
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
                          onClick={() => openInspector(card, null)}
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

        <div className="flex-1 space-y-3 overflow-y-auto bg-[#fafafa] p-3.5">
          {messages.length === 0 ? (
            <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs text-[#595959]">
              {t('autopilot.ask_placeholder', undefined, locale)}
            </div>
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={cn(
                  'flex flex-col gap-1',
                  msg.role === 'user' ? 'items-end' : 'items-start',
                )}
              >
                <div
                  className={cn(
                    'max-w-[88%] rounded-xl px-3 py-2 text-xs leading-relaxed whitespace-pre-wrap',
                    msg.role === 'user'
                      ? 'bg-[#161616] text-[#f5f5f5]'
                      : 'border border-[#e7e7e7] bg-[#ffffff] text-[#161616]',
                  )}
                >
                  {msg.text}
                </div>
                {msg.role === 'assistant' &&
                  (msg.model || msg.auditSeq != null || msg.decisionStatus) && (
                    <span className="px-1 font-mono-gamja text-[10px] text-[#666666]">
                      {[
                        msg.model || null,
                        msg.escalated ? 'deep' : null,
                        typeof msg.steps === 'number' && msg.steps > 0 ? `${msg.steps} steps` : null,
                        msg.decisionStatus ? msg.decisionStatus : null,
                        msg.auditSeq != null ? `BLAKE3 #${msg.auditSeq}` : null,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </span>
                  )}
              </div>
            ))
          )}
          {(busy || analyzing) && (
            <div className="flex items-start">
              <div className="rounded-xl border border-[#e7e7e7] bg-[#ffffff] px-3 py-2 text-xs text-[#595959]">
                Analyzing cluster state...
              </div>
            </div>
          )}
          <div ref={scrollEndRef} />
        </div>

        <div className="shrink-0 space-y-2 border-t border-[#efefef] bg-[#ffffff] p-3">
          <div className="flex flex-wrap gap-1.5">
            {suggestedChips.slice(0, 4).map((chip) => (
              <button
                key={chip}
                type="button"
                disabled={busy || analyzing}
                onClick={() => void sendPrompt(chip)}
                className="rounded-full border border-[#e7e7e7] bg-[#fafafa] px-2.5 py-1 text-[11px] font-medium text-[#161616] transition-gamja-fast hover:border-[#d4d4d4] hover:bg-[#f3f3f3] disabled:opacity-50"
              >
                {chip}
              </button>
            ))}
          </div>

          <form onSubmit={handleSubmit} className="flex items-center gap-2">
            <Input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={t('autopilot.ask_placeholder', undefined, locale)}
              aria-label={t('autopilot.ask_submit', undefined, locale)}
              disabled={busy || analyzing}
              className="min-w-0 flex-1 text-xs"
            />
            <Button
              type="submit"
              variant="primary"
              size="icon"
              disabled={busy || analyzing || !input.trim()}
              aria-label={t('autopilot.ask_submit', undefined, locale)}
            >
              <Send className="h-3.5 w-3.5" />
            </Button>
          </form>
        </div>
      </section>

      <DecisionAiCardDrawer
        open={drawerOpen}
        onOpenChange={setDrawerOpen}
        card={inspectedCard}
        prescription={inspectedRx}
        locale={locale}
        csrfToken={csrfToken}
        onAfterDecision={onAfterAction}
      />
    </>
  );
}
