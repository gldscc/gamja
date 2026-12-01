import * as React from 'react';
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
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, approveAutopilotCard, rejectAutopilotCard } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AutopilotApprovalCard, DecisionPrescription, Locale } from '@/lib/types';
import { DossierPanel } from './decision-ai/DossierPanel';
import { ReviewPanel } from './decision-ai/ReviewPanel';

export interface DecisionAiCardDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  card: AutopilotApprovalCard | null;
  prescription: DecisionPrescription | null;
  locale: Locale;
  csrfToken: string;
  onAfterDecision?: () => void;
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
  const decisionAction = useAsyncAction();
  const { reset: resetDecision } = decisionAction;
  const busy = decisionAction.loading;
  const errorMsg = decisionAction.error;

  React.useEffect(() => {
    resetDecision();
  }, [open, card?.card_id, prescription?.prescription_id, resetDecision]);

  const dossier = card?.dossier ?? prescription?.dossier ?? null;
  const review = card?.ai_review ?? prescription?.ai_review ?? null;
  const cardId = card?.card_id ?? prescription?.approval_card_id ?? null;
  const status = card?.status ?? prescription?.status ?? 'pending_approval';
  const isPending = status === 'pending' || status === 'pending_approval';
  const titleText = prescription?.title ?? card?.action_name ?? 'Decision AI Tier-2 Card';

  async function handleApprove() {
    if (!cardId || busy) return;
    const res = await decisionAction.run(() => approveAutopilotCard(cardId, csrfToken), {
      mapError: (err) =>
        err instanceof ApiError ? `Approve failed (${err.status})` : 'Approve failed',
    });
    if (res.ok) {
      onAfterDecision?.();
      onOpenChange(false);
    }
  }

  async function handleReject() {
    if (!cardId || busy) return;
    const res = await decisionAction.run(
      () =>
        rejectAutopilotCard(
          cardId,
          'Rejected by administrator via Decision AI inspector',
          csrfToken,
        ),
      {
        mapError: (err) =>
          err instanceof ApiError ? `Reject failed (${err.status})` : 'Reject failed',
      },
    );
    if (res.ok) {
      onAfterDecision?.();
      onOpenChange(false);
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
