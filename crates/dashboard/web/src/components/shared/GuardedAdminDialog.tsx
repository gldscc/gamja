import * as React from 'react';
import { AlertTriangle, Clock, ShieldAlert } from 'lucide-react';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Input } from '@/components/ui/input';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, executeAdminOp } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AdminOpExecuteReply, AdminOpPreviewReply, ConsoleAdminOp } from '@/lib/types';

export interface GuardedAdminDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  op: ConsoleAdminOp | null;
  preview: AdminOpPreviewReply | null;
  csrfToken: string;
  onExecuted?: (reply: AdminOpExecuteReply) => void;
  onConfirmOverride?: () => Promise<void>;
}

export function GuardedAdminDialog({
  open,
  onOpenChange,
  op,
  preview,
  csrfToken,
  onExecuted,
  onConfirmOverride,
}: GuardedAdminDialogProps) {
  const [confirmText, setConfirmText] = React.useState('');
  const action = useAsyncAction({
    mapError: (err) =>
      err instanceof ApiError && (err.status === 401 || err.status === 403)
        ? t('op.err_permission')
        : t('op.err_rejected'),
  });
  const { reset: resetAction } = action;
  const [remainingSecs, setRemainingSecs] = React.useState(0);

  React.useEffect(() => {
    if (!open || !preview) {
      setConfirmText('');
      resetAction();
      setRemainingSecs(0);
      return;
    }

    const computeRemaining = () => {
      if (preview.expires_at > 0) {
        const nowSecs = Math.floor(Date.now() / 1000);
        return Math.max(0, preview.expires_at - nowSecs);
      }
      return Math.max(0, preview.ttl_seconds);
    };

    setRemainingSecs(computeRemaining());
    const interval = setInterval(() => {
      setRemainingSecs((prev) => {
        if (preview.expires_at > 0) return computeRemaining();
        return Math.max(0, prev - 1);
      });
    }, 1000);

    return () => clearInterval(interval);
  }, [open, preview, resetAction]);

  if (!preview || (!op && !onConfirmOverride)) return null;

  const expected = preview.expected_confirmation;
  const expired = remainingSecs <= 0;
  const matchesTarget = confirmText.trim() === expected && expected.length > 0;
  const busy = action.loading;
  const error = action.error;
  const canSubmit = !busy && !expired && matchesTarget;

  async function handleConfirm(event: React.MouseEvent<HTMLButtonElement>) {
    event.preventDefault();
    if (!preview || !canSubmit) return;
    const request = await action.run(async () => {
      if (onConfirmOverride) {
        await onConfirmOverride();
        return null;
      }
      if (!op) return null;
      return executeAdminOp(op, preview.confirmation_token, confirmText.trim(), csrfToken);
    });
    if (!request.ok) return;

    // A resolved audited reply completes the confirmation even if execution
    // failed. Close the consumed confirmation and let the caller report the
    // operation outcome; a rejected request keeps the inline error visible.
    onOpenChange(false);
    if (request.value) onExecuted?.(request.value);
  }

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-danger" />
            <AlertDialogTitle>
              {t('op.confirm')}: <span className="font-code">{preview.action}</span>
            </AlertDialogTitle>
          </div>
          <AlertDialogDescription>{preview.impact}</AlertDialogDescription>
        </AlertDialogHeader>

        <div className="space-y-3">
          <div className="rounded-lg border border-line bg-canvas px-3.5 py-2.5 text-xs">
            <div className="flex items-center justify-between border-b border-line-soft py-1.5">
              <span className="text-muted">{t('op.target')}</span>
              <span className="font-code font-semibold text-ink">{preview.target}</span>
            </div>
            <div className="flex items-center justify-between border-b border-line-soft py-1.5">
              <span className="text-muted">{t('op.digest')}</span>
              <span className="font-code text-ink">
                {preview.confirmation_digest.slice(0, 16)}...
              </span>
            </div>
            <div className="flex items-center justify-between py-1.5">
              <span className="flex items-center gap-1 text-muted">
                <Clock className="h-3.5 w-3.5" />
                <span>{t('op.token_ttl')}</span>
              </span>
              <span
                className={
                  expired
                    ? 'tabular-nums font-semibold text-danger'
                    : 'tabular-nums font-semibold text-ink'
                }
              >
                {remainingSecs}s
              </span>
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="guarded-admin-confirm-input"
              className="block text-xs font-medium text-ink"
            >
              {t('op.type_target')}:{' '}
              <code className="rounded bg-soft px-1.5 py-0.5 font-code text-ink">
                {expected}
              </code>
            </label>
            <Input
              id="guarded-admin-confirm-input"
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              placeholder={expected}
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
            />
          </div>

          {(expired || error) && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{expired ? t('op.token_expired') : error}</span>
            </div>
          )}
        </div>

        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t('op.cancel')}</AlertDialogCancel>
          <AlertDialogAction
            variant="danger"
            disabled={!canSubmit}
            loading={busy}
            onClick={handleConfirm}
          >
            {t('op.execute')}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
