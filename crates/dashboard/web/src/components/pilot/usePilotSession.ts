import * as React from 'react';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { useLatestRequest } from '@/hooks/useLatestRequest';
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
  AutopilotStatus,
  CircuitBreakerStatus,
  DecisionPrescription,
  Tier2ApprovalMode,
} from '@/lib/types';
import {
  isAutopilotActive,
  normalizeTier2Mode,
  type PilotMessage,
  type PilotWidgetProps,
} from './pilotTypes';

function buildDerivedState(
  autopilotStatus: AutopilotStatus | null,
  livePrescriptions: DecisionPrescription[] | null,
  prescriptionsOpen: boolean,
  attachedTarget: PilotWidgetProps['attachedTarget'],
  suggestedFromServer: string[],
  locale: PilotWidgetProps['locale'],
) {
  const rawPrescriptions = livePrescriptions ?? autopilotStatus?.prescriptions ?? [];
  const activePrescriptions = [...rawPrescriptions].sort(
    (a, b) => (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0),
  );
  const visiblePrescriptions = activePrescriptions.slice(0, 6);
  const cards = autopilotStatus?.cards ?? [];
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

  return {
    activePrescriptions,
    visiblePrescriptions,
    cardsById,
    extraCards,
    pendingCount,
    confirmVerb,
    suggestedChips,
  };
}

export function usePilotSession({
  workspace,
  isAdmin,
  autopilotStatus,
  activeViewLabel,
  attachedTarget,
  open,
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
  const modeAction = useAsyncAction({
    mapError: (err) =>
      err instanceof ApiError
        ? `${t('decision_ai.mode_update_failed', undefined, locale)} (${err.status})`
        : t('decision_ai.mode_update_failed', undefined, locale),
  });
  const modeBusy = modeAction.loading;
  const modeError = modeAction.error ?? '';
  const [drawerOpen, setDrawerOpen] = React.useState(false);
  const [inspectedCard, setInspectedCard] = React.useState<AutopilotApprovalCard | null>(null);
  const [inspectedRx, setInspectedRx] = React.useState<DecisionPrescription | null>(null);
  const scrollEndRef = React.useRef<HTMLDivElement>(null);
  const prescriptionsReq = useLatestRequest();
  const promptReq = useLatestRequest();
  const analyzeReq = useLatestRequest();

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
    if (!open || workspace !== 'admin' || !isAdmin || !isConnectedAndConfigured) {
      prescriptionsReq.invalidate();
      return;
    }
    void prescriptionsReq.run(
      () => getAutopilotPrescriptions(),
      (res) => {
        if (Array.isArray(res?.prescriptions)) {
          setLivePrescriptions(res.prescriptions);
        }
      },
      () => {
        // Keep status-provided prescriptions if endpoint is unavailable.
      },
    );
    return () => {
      prescriptionsReq.invalidate();
    };
  }, [open, workspace, isAdmin, isConnectedAndConfigured, prescriptionsReq]);

  async function handleTier2ModeChange(nextMode: Tier2ApprovalMode) {
    if (modeBusy || nextMode === tier2Mode) return;
    const prevMode = tier2Mode;
    setTier2Mode(nextMode);
    const res = await modeAction.run(() => setDecisionAiMode(nextMode, csrfToken));
    if (res.ok) {
      setTier2Mode(normalizeTier2Mode(res.value.tier2_approval_mode));
      if (res.value.circuit_breaker) {
        setBreakerStatus(res.value.circuit_breaker);
      }
      onAfterAction();
    } else if (!res.aborted) {
      setTier2Mode(prevMode);
    }
  }

  function openInspector(card: AutopilotApprovalCard | null, rx: DecisionPrescription | null) {
    setInspectedCard(card);
    setInspectedRx(rx);
    setDrawerOpen(true);
  }

  async function sendPrompt(promptText: string) {
    const trimmed = promptText.trim();
    if (!trimmed || busy) return;

    const token = promptReq.begin();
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
      if (!promptReq.isCurrent(token)) return;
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
      await prescriptionsReq.run(
        () => getAutopilotPrescriptions(),
        (refreshed) => {
          if (Array.isArray(refreshed?.prescriptions)) {
            setLivePrescriptions(refreshed.prescriptions);
          }
        },
        () => {
          // Keep existing prescriptions if refresh fails.
        },
      );
      if (!promptReq.isCurrent(token)) return;
      onAfterAction();
    } catch (err) {
      if (!promptReq.isCurrent(token)) return;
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
      if (promptReq.isCurrent(token)) {
        setBusy(false);
      }
    }
  }

  async function handleRunAnalyze() {
    if (busy || analyzing) return;
    const token = analyzeReq.begin();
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
      if (!analyzeReq.isCurrent(token)) return;
      const rxToken = prescriptionsReq.begin();
      const refreshed = await getAutopilotPrescriptions().catch(() => null);
      if (prescriptionsReq.isCurrent(rxToken)) {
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
      }
      if (!analyzeReq.isCurrent(token)) return;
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
      if (!analyzeReq.isCurrent(token)) return;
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
      if (analyzeReq.isCurrent(token)) {
        setAnalyzing(false);
      }
    }
  }

  const derived = buildDerivedState(
    autopilotStatus,
    livePrescriptions,
    prescriptionsOpen,
    attachedTarget,
    suggestedFromServer,
    locale,
  );

  const effectiveBreaker: CircuitBreakerStatus = breakerStatus ?? {
    count: 0,
    limit: 12,
    remaining: 12,
    tripped: false,
  };

  return {
    isConnectedAndConfigured,
    messages,
    prescriptionsOpen,
    setPrescriptionsOpen,
    input,
    setInput,
    busy,
    analyzing,
    tier2Mode,
    modeBusy,
    modeError,
    effectiveBreaker,
    drawerOpen,
    setDrawerOpen,
    inspectedCard,
    inspectedRx,
    scrollEndRef,
    handleTier2ModeChange,
    openInspector,
    sendPrompt,
    handleRunAnalyze,
    ...derived,
  };
}
