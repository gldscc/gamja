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
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const [remainingSecs, setRemainingSecs] = React.useState(0);

  React.useEffect(() => {
    if (!open || !preview) {
      setConfirmText('');
      setError('');
      setBusy(false);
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
  }, [open, preview]);

  if (!preview || (!op && !onConfirmOverride)) return null;

  const expected = preview.expected_confirmation;
  const expired = remainingSecs <= 0;
  const matchesTarget = confirmText.trim() === expected && expected.length > 0;
  const canSubmit = !busy && !expired && matchesTarget;

  async function handleConfirm(event: React.MouseEvent<HTMLButtonElement>) {
    event.preventDefault();
    if (!preview || !canSubmit) return;
    setBusy(true);
    setError('');
    try {
      if (onConfirmOverride) {
        await onConfirmOverride();
        onOpenChange(false);
        return;
      }
      if (!op) return;
      const reply = await executeAdminOp(
        op,
        preview.confirmation_token,
        confirmText.trim(),
        csrfToken,
      );
      onOpenChange(false);
      onExecuted?.(reply);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        setError('Permission denied or confirmation token expired.');
      } else {
        setError('Operation rejected. Verify the exact target ID.');
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[#b91c1c]" />
            <AlertDialogTitle>
              {t('op.confirm')}: <span className="font-mono-gamja">{preview.action}</span>
            </AlertDialogTitle>
          </div>
          <AlertDialogDescription>{preview.impact}</AlertDialogDescription>
        </AlertDialogHeader>

        <div className="space-y-3">
          <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] px-3.5 py-2.5 text-xs">
            <div className="flex items-center justify-between border-b border-[#efefef] py-1.5">
              <span className="text-[#595959]">Target</span>
              <span className="font-mono-gamja font-semibold text-[#161616]">{preview.target}</span>
            </div>
            <div className="flex items-center justify-between border-b border-[#efefef] py-1.5">
              <span className="text-[#595959]">Digest</span>
              <span className="font-mono-gamja text-[#161616]">
                {preview.confirmation_digest.slice(0, 16)}...
              </span>
            </div>
            <div className="flex items-center justify-between py-1.5">
              <span className="flex items-center gap-1 text-[#595959]">
                <Clock className="h-3.5 w-3.5" />
                <span>{t('op.token_ttl')}</span>
              </span>
              <span
                className={
                  expired
                    ? 'font-mono-gamja font-semibold text-[#b91c1c]'
                    : 'font-mono-gamja font-semibold text-[#161616]'
                }
              >
                {remainingSecs}s
              </span>
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="guarded-admin-confirm-input"
              className="block text-xs font-medium text-[#161616]"
            >
              {t('op.type_target')}:{' '}
              <code className="rounded bg-[#f3f3f3] px-1.5 py-0.5 font-mono-gamja text-[#161616]">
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
              className="flex items-start gap-2 rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{expired ? t('op.token_expired') : error}</span>
            </div>
          )}
        </div>

        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t('op.cancel')}</AlertDialogCancel>
          <AlertDialogAction variant="danger" disabled={!canSubmit} onClick={handleConfirm}>
            {busy ? 'Executing...' : t('op.execute')}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
