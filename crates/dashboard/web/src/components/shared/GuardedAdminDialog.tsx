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
import { ApiError, executeAdminOp, RequestTimeoutError } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AdminOpExecuteReply, AdminOpPreviewReply, ConsoleAdminOp } from '@/lib/types';

type ForbiddenProps<K extends PropertyKey> = { readonly [P in K]?: never };

type RemovedLegacyGuardedProps = ForbiddenProps<'onConfirmOverride'>;

type ServerOnlyGuardedKeys =
  | 'op'
  | 'preview'
  | 'csrfToken'
  | 'onExecuted'
  | 'expected_confirmation'
  | 'confirmation_token'
  | 'confirmation_digest'
  | 'expires_at'
  | 'ttl_seconds';

type LocalOnlyGuardedKeys =
  | 'action'
  | 'target'
  | 'impact'
  | 'expectedText'
  | 'localTimeoutMs'
  | 'onAcknowledge'
  | 'onAcknowledged'
  | 'reconciliationMessage';

export interface GuardedServerConfirmationProps
  extends ForbiddenProps<LocalOnlyGuardedKeys>,
    RemovedLegacyGuardedProps {
  kind: 'server_confirmation';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  op: ConsoleAdminOp;
  preview: AdminOpPreviewReply;
  csrfToken: string;
  onExecuted?: (reply: AdminOpExecuteReply) => void;
  onOutcomeUncertain?: () => void;
}

export interface GuardedLocalAcknowledgementProps
  extends ForbiddenProps<ServerOnlyGuardedKeys>,
    RemovedLegacyGuardedProps {
  kind: 'local_acknowledgement';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  action: string;
  target: string;
  impact: string;
  expectedText: string;
  localTimeoutMs: number;
  onAcknowledge: (signal: AbortSignal) => Promise<void>;
  onAcknowledged?: () => void;
  /** A stale target selection cannot submit until reselected after reconciliation. */
  reconciliationMessage?: string;
  onOutcomeUncertain?: () => void;
}

export type GuardedAdminDialogProps =
  | GuardedServerConfirmationProps
  | GuardedLocalAcknowledgementProps;

function computeLocalDeadlineMs(localTimeoutMs: number, nowMs = Date.now()): number | null {
  if (!Number.isFinite(localTimeoutMs) || localTimeoutMs <= 0) return null;
  return nowMs + localTimeoutMs;
}

function computeRemainingSecsFromDeadlineMs(
  deadlineMs: number | null,
  nowMs = Date.now(),
): number {
  if (deadlineMs === null) return 0;
  const remainingMs = deadlineMs - nowMs;
  if (remainingMs <= 0) return 0;
  return Math.ceil(remainingMs / 1000);
}

function computeServerRemainingSecs(preview: AdminOpPreviewReply): number {
  if (preview.expires_at > 0) {
    const nowSecs = Math.floor(Date.now() / 1000);
    return Math.max(0, preview.expires_at - nowSecs);
  }
  return Math.max(0, preview.ttl_seconds);
}

export function GuardedAdminDialog(props: GuardedAdminDialogProps) {
  const { open, onOpenChange, kind } = props;
  const serverPreview = kind === 'server_confirmation' ? props.preview : null;
  const localAction = kind === 'local_acknowledgement' ? props.action : null;
  const localTarget = kind === 'local_acknowledgement' ? props.target : null;
  const localExpectedText = kind === 'local_acknowledgement' ? props.expectedText : null;
  const localTimeoutMs = kind === 'local_acknowledgement' ? props.localTimeoutMs : 0;

  const [confirmText, setConfirmText] = React.useState('');
  const action = useAsyncAction({
    mapError: (err) => {
      if (err instanceof RequestTimeoutError) {
        return kind === 'server_confirmation'
          ? t('op.err_timeout')
          : t('op.err_local_timeout');
      }
      const isPermissionError = err instanceof ApiError && (err.status === 401 || err.status === 403);
      if (kind === 'server_confirmation') {
        return isPermissionError ? t('op.err_permission') : t('op.err_rejected');
      }
      return isPermissionError ? t('op.err_local_permission') : t('op.err_local_failed');
    },
  });
  const { reset: resetAction } = action;
  const localDeadlineMsRef = React.useRef<number | null>(
    props.open && props.kind === 'local_acknowledgement'
      ? computeLocalDeadlineMs(props.localTimeoutMs)
      : null,
  );
  const [remainingSecs, setRemainingSecs] = React.useState(() => {
    if (!props.open) return 0;
    return props.kind === 'server_confirmation'
      ? computeServerRemainingSecs(props.preview)
      : computeRemainingSecsFromDeadlineMs(localDeadlineMsRef.current);
  });

  React.useLayoutEffect(() => {
    setConfirmText('');
    resetAction();
    if (!open) {
      localDeadlineMsRef.current = null;
      setRemainingSecs(0);
      return;
    }

    if (serverPreview) {
      localDeadlineMsRef.current = null;
      setRemainingSecs(computeServerRemainingSecs(serverPreview));
      const interval = setInterval(() => {
        setRemainingSecs((prev) => {
          if (serverPreview.expires_at > 0) return computeServerRemainingSecs(serverPreview);
          return Math.max(0, prev - 1);
        });
      }, 1000);
      return () => clearInterval(interval);
    }

    const deadlineMs = computeLocalDeadlineMs(localTimeoutMs);
    localDeadlineMsRef.current = deadlineMs;
    setRemainingSecs(computeRemainingSecsFromDeadlineMs(deadlineMs));
    if (deadlineMs === null) {
      return;
    }

    const interval = setInterval(() => {
      const nextRemaining = computeRemainingSecsFromDeadlineMs(deadlineMs);
      setRemainingSecs(nextRemaining);
      if (nextRemaining <= 0) {
        clearInterval(interval);
      }
    }, 1000);
    return () => clearInterval(interval);
  }, [
    open,
    kind,
    serverPreview,
    localAction,
    localTarget,
    localExpectedText,
    localTimeoutMs,
    resetAction,
  ]);

  const actionLabel = kind === 'server_confirmation' ? props.preview.action : props.action;
  const targetLabel = kind === 'server_confirmation' ? props.preview.target : props.target;
  const impactText = kind === 'server_confirmation' ? props.preview.impact : props.impact;
  const expected =
    kind === 'server_confirmation' ? props.preview.expected_confirmation : props.expectedText;
  const expired = remainingSecs <= 0;
  const matchesTarget = confirmText.trim() === expected && expected.length > 0;
  const busy = action.loading;
  const reconciliationMessage = kind === 'local_acknowledgement' ? props.reconciliationMessage : undefined;
  const requiresReconciliation = action.timedOut || Boolean(reconciliationMessage);
  const error = reconciliationMessage ?? action.error;
  const canSubmit = !busy && !expired && !requiresReconciliation && matchesTarget;

  async function handleConfirm(event: React.MouseEvent<HTMLButtonElement>) {
    event.preventDefault();
    if (!canSubmit) return;
    if (props.kind === 'server_confirmation') {
      await action.run(
        (signal) =>
          executeAdminOp(
            props.op,
            props.preview.confirmation_token,
            confirmText.trim(),
            props.csrfToken,
            { signal },
          ),
        {
          onSuccess: (reply) => {
            // An audited reply consumes the confirmation even if execution
            // failed; the caller reports the actual outcome.
            onOpenChange(false);
            props.onExecuted?.(reply);
          },
          onError: (err) => {
            if (err instanceof RequestTimeoutError) {
              props.onOutcomeUncertain?.();
            }
          },
        },
      );
      return;
    }

    if (computeRemainingSecsFromDeadlineMs(localDeadlineMsRef.current) <= 0) {
      setRemainingSecs(0);
      return;
    }

    await action.run((signal) => props.onAcknowledge(signal), {
      onSuccess: () => {
        props.onAcknowledged?.();
        onOpenChange(false);
      },
      onError: (err) => {
        if (err instanceof RequestTimeoutError) {
          props.onOutcomeUncertain?.();
        }
      },
    });
  }

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-danger" />
            <AlertDialogTitle>
              {t('op.confirm')}: <span className="font-code">{actionLabel}</span>
            </AlertDialogTitle>
          </div>
          <AlertDialogDescription>{impactText}</AlertDialogDescription>
        </AlertDialogHeader>

        <div className="space-y-3">
          <div
            className={
              kind === 'server_confirmation'
                ? 'rounded-lg border border-line bg-soft px-3 py-2 text-xs text-ink'
                : 'rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn-strong'
            }
          >
            {kind === 'server_confirmation' ? t('op.assurance_server') : t('op.assurance_local')}
          </div>

          <div className="rounded-lg border border-line bg-canvas px-3.5 py-2.5 text-xs">
            <div className="flex items-center justify-between border-b border-line-soft py-1.5">
              <span className="text-muted">{t('op.target')}</span>
              <span className="font-code font-semibold text-ink">{targetLabel}</span>
            </div>
            {props.kind === 'server_confirmation' && (
              <div className="flex items-center justify-between border-b border-line-soft py-1.5">
                <span className="text-muted">{t('op.digest')}</span>
                <span className="font-code text-ink">
                  {props.preview.confirmation_digest.slice(0, 16)}...
                </span>
              </div>
            )}
            <div className="flex items-center justify-between py-1.5">
              <span className="flex items-center gap-1 text-muted">
                <Clock className="h-3.5 w-3.5" />
                <span>
                  {kind === 'server_confirmation' ? t('op.token_ttl') : t('op.local_timeout')}
                </span>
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
              className={
                requiresReconciliation
                  ? 'flex items-start gap-2 rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn-strong'
                  : 'flex items-start gap-2 rounded-lg border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong'
              }
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                {requiresReconciliation
                  ? error
                  : expired
                    ? kind === 'server_confirmation'
                      ? t('op.token_expired')
                      : t('op.local_timeout_expired')
                    : error}
              </span>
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
