import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { StaleNotice } from '@/components/shared/state';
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
import { useAsyncAction } from '@/hooks/useAsyncAction';
import type { SyncState } from '@/hooks/useConsolePolling';
import {
  ApiError,
  approveAutopilotCard,
  rejectAutopilotCard,
  RequestTimeoutError,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AutopilotApprovalCard, DecisionPrescription, Locale } from '@/lib/types';
import { DossierPanel } from './decision-ai/DossierPanel';
import { ReviewPanel } from './decision-ai/ReviewPanel';
import { resolveDecisionPresentation } from './pilotDerivedState';

export interface DecisionAiCardDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  card: AutopilotApprovalCard | null;
  prescription: DecisionPrescription | null;
  autopilotSync?: SyncState;
  locale: Locale;
  csrfToken: string;
  onAfterDecision?: () => void;
}

export function DecisionAiCardDrawer({
  open,
  onOpenChange,
  card,
  prescription,
  autopilotSync,
  locale,
  csrfToken,
  onAfterDecision,
}: DecisionAiCardDrawerProps) {
  const decisionAction = useAsyncAction();
  const { reset: resetDecision } = decisionAction;
  const busy = decisionAction.loading;
  const errorMsg = decisionAction.error;
  const outcomeUncertain = decisionAction.timedOut;

  React.useEffect(() => {
    resetDecision();
  }, [open, card?.card_id, prescription?.prescription_id, resetDecision]);

  const { dossier, review, cardId, status, canConfirm } = resolveDecisionPresentation(
    card,
    prescription,
  );
  const titleText = prescription?.title ?? card?.action_name ?? t('decision_ai.card_fallback_title', undefined, locale);

  async function handleApprove() {
    if (!cardId || busy) return;
    let timedOut = false;
    const res = await decisionAction.run(
      (signal) => approveAutopilotCard(cardId, csrfToken, { signal }),
      {
        mapError: (err) => {
          if (err instanceof RequestTimeoutError) {
            return t('decision_ai.approve_timeout', undefined, locale);
          }
          return err instanceof ApiError
            ? t('decision_ai.approve_failed_status', { status: err.status }, locale)
            : t('decision_ai.approve_failed', undefined, locale);
        },
        onError: (err) => {
          if (err instanceof RequestTimeoutError) {
            timedOut = true;
          }
        },
      },
    );
    if (res.ok) {
      onAfterDecision?.();
      onOpenChange(false);
    } else if (!res.aborted && timedOut) {
      onAfterDecision?.();
    }
  }

  async function handleReject() {
    if (!cardId || busy) return;
    let timedOut = false;
    const res = await decisionAction.run(
      (signal) =>
        rejectAutopilotCard(
          cardId,
          'Rejected by administrator via Decision AI inspector',
          csrfToken,
          { signal },
        ),
      {
        mapError: (err) => {
          if (err instanceof RequestTimeoutError) {
            return t('decision_ai.reject_timeout', undefined, locale);
          }
          return err instanceof ApiError
            ? t('decision_ai.reject_failed_status', { status: err.status }, locale)
            : t('decision_ai.reject_failed', undefined, locale);
        },
        onError: (err) => {
          if (err instanceof RequestTimeoutError) {
            timedOut = true;
          }
        },
      },
    );
    if (res.ok) {
      onAfterDecision?.();
      onOpenChange(false);
    } else if (!res.aborted && timedOut) {
      onAfterDecision?.();
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full max-w-4xl">
        <SheetHeader>
          <div className="flex flex-wrap items-center gap-2">
            <SheetTitle>{t('decision_ai.drawer_title', undefined, locale)}</SheetTitle>
            <StatusLabel state={status} />
            {cardId && (
              <span className="font-code text-2xs text-muted">{cardId}</span>
            )}
          </div>
          <SheetDescription>
            {`${titleText} (${t('decision_ai.drawer_desc', undefined, locale)})`}
          </SheetDescription>
        </SheetHeader>

        <SheetBody>
          {autopilotSync?.status === 'error' && autopilotSync.error && (
            <StaleNotice
              error={autopilotSync.error}
              subject={t('autopilot.title', undefined, locale)}
              updatedAt={autopilotSync.updatedAt}
              onRetry={onAfterDecision}
              className="mb-3"
            />
          )}
          {errorMsg && (
            <div
              role="alert"
              className={
                outcomeUncertain
                  ? 'mb-3 rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn-strong'
                  : 'mb-3 rounded-lg border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong'
              }
            >
              {errorMsg}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <section aria-label={t('decision_ai.dossier_section', undefined, locale)} className="space-y-2">
              <h3 className="text-xs font-semibold tracking-wide text-muted uppercase">
                {t('decision_ai.dossier_section', undefined, locale)}
              </h3>
              <DossierPanel dossier={dossier} locale={locale} />
            </section>

            <section aria-label={t('decision_ai.review_section', undefined, locale)} className="space-y-2">
              <h3 className="text-xs font-semibold tracking-wide text-muted uppercase">
                {t('decision_ai.review_section', undefined, locale)}
              </h3>
              <ReviewPanel review={review} card={card} locale={locale} />
            </section>
          </div>
        </SheetBody>

        {cardId && canConfirm && (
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
