import * as React from 'react';
import { DecisionAiCardDrawer } from '@/components/pilot/DecisionAiCardDrawer';
import {
  DOCK_CLASS,
  type DockNotificationState,
  useDockFootprint,
} from '@/components/shared/notifications';
import { t } from '@/lib/i18n';
import type { AutopilotStatus } from '@/lib/types';
import { cn } from '@/lib/utils';
import { Header, PilotDecisionBar } from './Header';
import { createPilotDraftStore, InputBar } from './InputBar';
import { MessageList } from './MessageList';
import { PrescriptionsSection } from './PrescriptionsSection';
import { isAutopilotActive, type PilotWidgetProps } from './pilotTypes';
import { usePilotSession } from './usePilotSession';

export { isAutopilotActive };

export function PilotWidget(props: PilotWidgetProps) {
  const { workspace, isAdmin, autopilotStatus, open } = props;
  const visible =
    workspace === 'admin' &&
    isAdmin &&
    isAutopilotActive(autopilotStatus) &&
    Boolean(autopilotStatus);
  const dockNotifications = useDockFootprint(!visible ? 'none' : open ? 'panel' : 'launcher');

  if (!visible || !autopilotStatus) {
    return null;
  }

  return (
    <PilotWidgetSession
      {...props}
      autopilotStatus={autopilotStatus}
      dockNotifications={dockNotifications}
    />
  );
}

interface PilotWidgetSessionProps extends Omit<PilotWidgetProps, 'autopilotStatus'> {
  autopilotStatus: AutopilotStatus;
  dockNotifications: DockNotificationState;
}

function PilotWidgetSession(props: PilotWidgetSessionProps) {
  const {
    autopilotStatus,
    dockNotifications,
    attachedTarget,
    open,
    onOpenChange,
    onClearAttachedTarget,
    onAfterAction,
    csrfToken,
    locale,
  } = props;

  const session = usePilotSession(props);
  const [draftStore] = React.useState(createPilotDraftStore);

  const isLlmEnabled =
    autopilotStatus.llm_enabled !== undefined
      ? autopilotStatus.llm_enabled
      : autopilotStatus.mode !== 'disabled' &&
        autopilotStatus.mode !== 'native_only' &&
        autopilotStatus.mode !== 'native' &&
        Boolean(autopilotStatus.configured);

  const modeLabel = isLlmEnabled
    ? t('autopilot.mode_hybrid', undefined, locale)
    : t('autopilot.mode_native', undefined, locale);

  if (!open) {
    return (
      <div className={cn('launcher-enter', DOCK_CLASS.launcher)}>
        <button
          type="button"
          onClick={() => onOpenChange(true)}
          aria-label={t('pilot.open', undefined, locale)}
          className={cn(
            DOCK_CLASS.launcherTrigger,
            'inline-flex items-center gap-2 rounded-full border border-rail-border bg-rail px-4 text-xs font-medium text-rail-ink shadow-lg transition-gamja hover:-translate-y-px hover:bg-rail-surface active:scale-95',
          )}
        >
          <img src="/console/assets/brand/mark-inverse.svg" alt="" className="h-4 w-4 shrink-0" />
          <span>Pilot</span>
          {session.pendingCount > 0 && (
            <span className="text-rail-muted tabular-nums">{session.pendingCount}</span>
          )}
        </button>
      </div>
    );
  }

  return (
    <>
      <section
        aria-label={t('autopilot.title', undefined, locale)}
        data-dock-notifications={dockNotifications}
        className={cn(
          'panel-pop',
          DOCK_CLASS.panel,
          'flex flex-col overflow-hidden rounded-xl border border-line bg-surface text-ink shadow-2xl',
        )}
      >
        <Header
          modeLabel={modeLabel}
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

        <PrescriptionsSection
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

        <MessageList
          messages={session.messages}
          loading={session.busy || session.analyzing}
          locale={locale}
          scrollEndRef={session.scrollEndRef}
        />

        <InputBar
          draftStore={draftStore}
          suggestedChips={session.suggestedChips}
          disabled={session.busy || session.analyzing}
          locale={locale}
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
