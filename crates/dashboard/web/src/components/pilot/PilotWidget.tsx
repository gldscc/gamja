import { DecisionAiCardDrawer } from '@/components/pilot/DecisionAiCardDrawer';
import { t } from '@/lib/i18n';
import { PilotDecisionBar, PilotHeader } from './PilotHeader';
import { PilotInputBar } from './PilotInputBar';
import { PilotMessageList } from './PilotMessageList';
import { PilotPrescriptionsSection } from './PilotPrescriptionsSection';
import { isAutopilotActive, type PilotMessage, type PilotWidgetProps } from './pilotTypes';
import { usePilotSession } from './usePilotSession';

export { isAutopilotActive, type PilotMessage, type PilotWidgetProps };

export function PilotWidget(props: PilotWidgetProps) {
  const {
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
  } = props;

  const session = usePilotSession(props);

  if (workspace !== 'admin' || !isAdmin || !session.isConnectedAndConfigured || !autopilotStatus) {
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
          {session.pendingCount > 0 && (
            <span className="inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-[#f5f5f5] px-1.5 font-mono-gamja text-[11px] font-semibold text-[#151515] tabular-nums">
              {session.pendingCount}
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
        <PilotHeader
          isLlmEnabled={isLlmEnabled}
          modePillLabel={modePillLabel}
          activeViewLabel={activeViewLabel}
          attachedTarget={attachedTarget}
          busy={session.busy}
          analyzing={session.analyzing}
          locale={locale}
          onClearAttachedTarget={onClearAttachedTarget}
          onRunAnalyze={() => void session.handleRunAnalyze()}
          onClose={() => onOpenChange(false)}
        />

        <PilotDecisionBar
          tier2Mode={session.tier2Mode}
          modeBusy={session.modeBusy}
          modeError={session.modeError}
          breaker={session.effectiveBreaker}
          locale={locale}
          onTier2ModeChange={(nextMode) => void session.handleTier2ModeChange(nextMode)}
        />

        <PilotPrescriptionsSection
          open={session.prescriptionsOpen}
          totalCount={session.activePrescriptions.length}
          visiblePrescriptions={session.visiblePrescriptions}
          extraCards={session.extraCards}
          cardsById={session.cardsById}
          confirmVerb={session.confirmVerb}
          disabled={session.busy || session.analyzing}
          locale={locale}
          onToggleOpen={() => session.setPrescriptionsOpen((prev) => !prev)}
          onSendPrompt={(text) => void session.sendPrompt(text)}
          onInspect={session.openInspector}
        />

        <PilotMessageList
          messages={session.messages}
          loading={session.busy || session.analyzing}
          locale={locale}
          scrollEndRef={session.scrollEndRef}
        />

        <PilotInputBar
          suggestedChips={session.suggestedChips}
          input={session.input}
          disabled={session.busy || session.analyzing}
          locale={locale}
          onInputChange={session.setInput}
          onSendPrompt={(text) => void session.sendPrompt(text)}
        />
      </section>

      <DecisionAiCardDrawer
        open={session.drawerOpen}
        onOpenChange={session.setDrawerOpen}
        card={session.inspectedCard}
        prescription={session.inspectedRx}
        locale={locale}
        csrfToken={csrfToken}
        onAfterDecision={onAfterAction}
      />
    </>
  );
}
