import { RefreshCw, X } from 'lucide-react';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { t } from '@/lib/i18n';
import type {
  AutopilotContext,
  CircuitBreakerStatus,
  Locale,
  Tier2ApprovalMode,
} from '@/lib/types';
import { cn } from '@/lib/utils';

interface HeaderProps {
  isLlmEnabled: boolean;
  modePillLabel: string;
  activeViewLabel: string;
  attachedTarget: AutopilotContext | null;
  busy: boolean;
  analyzing: boolean;
  locale: Locale;
  onClearAttachedTarget: () => void;
  onRunAnalyze: () => void;
  onClose: () => void;
}

export function Header({
  isLlmEnabled,
  modePillLabel,
  activeViewLabel,
  attachedTarget,
  busy,
  analyzing,
  locale,
  onClearAttachedTarget,
  onRunAnalyze,
  onClose,
}: HeaderProps) {
  return (
    <header className="flex shrink-0 items-center justify-between gap-2 border-b border-rail-hover bg-rail px-3 py-2.5 text-rail-ink">
      <div className="flex min-w-0 items-center gap-1.5">
        <img
          src="/console/assets/brand/mark-inverse.svg"
          alt=""
          className="h-4 w-4 shrink-0"
        />
        <span className="shrink-0 text-xs font-semibold">Pilot</span>
        <span
          className={cn(
            'shrink-0 rounded-full border px-2 py-0.5 text-2xs font-medium',
            isLlmEnabled
              ? 'border-rail-border bg-rail-surface text-rail-ink'
              : 'border-rail-border bg-rail-hover text-rail-ink',
          )}
        >
          {modePillLabel}
        </span>
        <span className="max-w-[84px] truncate rounded-full border border-rail-border bg-rail-surface px-2 py-0.5 text-2xs font-medium text-rail-secondary">
          {activeViewLabel}
        </span>
        {attachedTarget && (
          <span className="inline-flex max-w-[108px] items-center gap-1 rounded-full border border-rail-border bg-rail-hover px-2 py-0.5 font-mono-gamja text-2xs text-rail-ink">
            <span className="truncate">{attachedTarget.id}</span>
            <button
              type="button"
              onClick={onClearAttachedTarget}
              aria-label="Detach target"
              className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full text-rail-muted hover:text-rail-ink"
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
          onClick={onRunAnalyze}
          title={t('autopilot.run_native_decision', undefined, locale)}
          className="inline-flex h-7 items-center gap-1 rounded-md border border-rail-border bg-rail-surface px-2 text-2xs font-medium text-rail-ink transition-gamja-fast hover:bg-rail-hover disabled:opacity-50"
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
          onClick={onClose}
          aria-label="Close Pilot"
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-rail-muted transition-gamja-fast hover:bg-rail-surface hover:text-rail-ink"
        >
          <X className="h-4 w-4" />
        </button>
      </div>
    </header>
  );
}

interface PilotDecisionBarProps {
  tier2Mode: Tier2ApprovalMode;
  modeBusy: boolean;
  modeError: string;
  breaker: CircuitBreakerStatus;
  locale: Locale;
  onTier2ModeChange: (nextMode: Tier2ApprovalMode) => void;
}

export function PilotDecisionBar({
  tier2Mode,
  modeBusy,
  modeError,
  breaker,
  locale,
  onTier2ModeChange,
}: PilotDecisionBarProps) {
  return (
    <div className="shrink-0 border-b border-line bg-wash px-3 py-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <span className="text-2xs font-semibold tracking-wide text-muted uppercase">
            {t('decision_ai.brand', undefined, locale)}
          </span>
          <div className="w-[118px]">
            <Select
              value={tier2Mode}
              disabled={modeBusy}
              onValueChange={(value) => onTier2ModeChange(value as Tier2ApprovalMode)}
            >
              <SelectTrigger
                size="sm"
                aria-label={t('decision_ai.tier2_mode', undefined, locale)}
                className="h-6 px-2 text-2xs"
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
            'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono-gamja text-2xs font-medium tabular-nums',
            breaker.tripped
              ? 'border-danger-line bg-danger-bg text-danger-strong'
              : 'border-line bg-surface text-ink-2',
          )}
        >
          <span>{t('decision_ai.breaker_label', undefined, locale)}</span>
          <span>{`${breaker.count} / ${breaker.limit}`}</span>
        </span>
      </div>
      {modeError && (
        <div className="mt-1 text-2xs text-danger-strong">{modeError}</div>
      )}
    </div>
  );
}
