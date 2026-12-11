import * as React from 'react';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { ApiError, askAutopilot, runAutopilotDecide, setDecisionAiMode } from '@/lib/api';
import { t } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  CircuitBreakerStatus,
  DecisionPrescription,
  Tier2ApprovalMode,
} from '@/lib/types';
import {
  appendBoundedPilotMessage,
  buildAnalyzePayload,
  DEFAULT_CIRCUIT_BREAKER,
  derivePrescriptionSnapshot,
  deriveSuggestedChips,
  formatAnalyzePrescriptionText,
  formatPilotApiError,
  makePilotMessageId,
} from './pilotDerivedState';
import {
  isAutopilotActive,
  normalizeTier2Mode,
  type PilotMessage,
  type PilotWidgetProps,
} from './pilotTypes';
import { usePilotPrescriptions } from './usePilotPrescriptions';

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
  const promptReq = useLatestRequest();
  const analyzeReq = useLatestRequest();

  const isConnectedAndConfigured = isAutopilotActive(autopilotStatus);
  const {
    livePrescriptions,
    prescriptionsOpen,
    setPrescriptionsOpen,
    refreshPrescriptions,
    refreshPrescriptionsAfterAnalyze,
  } = usePilotPrescriptions({
    open,
    workspace,
    isAdmin,
    isConnectedAndConfigured,
    autopilotStatus,
  });

  React.useEffect(() => {
    setTier2Mode(normalizeTier2Mode(autopilotStatus?.tier2_approval_mode));
  }, [autopilotStatus?.tier2_approval_mode]);

  React.useEffect(() => {
    setBreakerStatus(autopilotStatus?.circuit_breaker ?? null);
  }, [autopilotStatus?.circuit_breaker]);

  React.useEffect(() => {
    if (!open) return;
    scrollEndRef.current?.scrollIntoView?.({ behavior: 'smooth' });
  }, [messages, open]);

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
    setMessages((prev) =>
      appendBoundedPilotMessage(prev, {
        id: makePilotMessageId('u'),
        role: 'user',
        text: trimmed,
      }),
    );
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
        id: makePilotMessageId('a'),
        role: 'assistant',
        text: reply.answer || '-',
        model: reply.model_used,
        escalated: reply.escalated_to_deep,
        steps: reply.steps_taken,
        auditSeq: reply.audit_seq ?? null,
        decisionStatus: reply.decision_status ?? null,
      };
      setMessages((prev) => appendBoundedPilotMessage(prev, assistantMsg));
      await refreshPrescriptions();
      if (!promptReq.isCurrent(token)) return;
      onAfterAction();
    } catch (err) {
      if (!promptReq.isCurrent(token)) return;
      setMessages((prev) =>
        appendBoundedPilotMessage(prev, {
          id: makePilotMessageId('e'),
          role: 'assistant',
          text: formatPilotApiError(
            err,
            t('pilot.request_failed', undefined, locale),
            t('pilot.request_unavailable', undefined, locale),
          ),
        }),
      );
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
      const evalResult = await runAutopilotDecide(
        buildAnalyzePayload(attachedTarget, activeViewLabel),
        csrfToken,
      );
      if (!analyzeReq.isCurrent(token)) return;
      await refreshPrescriptionsAfterAnalyze(evalResult?.prescription);
      if (!analyzeReq.isCurrent(token)) return;
      if (evalResult?.prescription) {
        const rx = evalResult.prescription;
        setMessages((prev) =>
          appendBoundedPilotMessage(prev, {
            id: makePilotMessageId('d'),
            role: 'assistant',
            text: formatAnalyzePrescriptionText(rx),
            model: 'native-decision-engine',
            auditSeq: rx.audit_seq,
            decisionStatus: rx.status,
          }),
        );
      }
      setPrescriptionsOpen(true);
      onAfterAction();
    } catch (err) {
      if (!analyzeReq.isCurrent(token)) return;
      setMessages((prev) =>
        appendBoundedPilotMessage(prev, {
          id: makePilotMessageId('de'),
          role: 'assistant',
          text: formatPilotApiError(
            err,
            t('pilot.native_failed', undefined, locale),
            t('pilot.native_unavailable', undefined, locale),
          ),
        }),
      );
    } finally {
      if (analyzeReq.isCurrent(token)) {
        setAnalyzing(false);
      }
    }
  }

  const prescriptionSnapshot = React.useMemo(
    () =>
      derivePrescriptionSnapshot(
        autopilotStatus?.prescriptions,
        livePrescriptions,
        autopilotStatus?.cards,
      ),
    [autopilotStatus?.prescriptions, livePrescriptions, autopilotStatus?.cards],
  );

  const chipState = React.useMemo(
    () =>
      deriveSuggestedChips(
        prescriptionSnapshot,
        prescriptionsOpen,
        attachedTarget,
        suggestedFromServer,
        locale,
      ),
    [prescriptionSnapshot, prescriptionsOpen, attachedTarget, suggestedFromServer, locale],
  );

  return {
    messages,
    prescriptionsOpen,
    setPrescriptionsOpen,
    busy,
    analyzing,
    tier2Mode,
    modeBusy,
    modeError,
    effectiveBreaker: breakerStatus ?? DEFAULT_CIRCUIT_BREAKER,
    drawerOpen,
    setDrawerOpen,
    inspectedCard,
    inspectedRx,
    scrollEndRef,
    handleTier2ModeChange,
    openInspector,
    sendPrompt,
    handleRunAnalyze,
    ...prescriptionSnapshot,
    ...chipState,
  };
}
