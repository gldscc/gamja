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

interface PilotHeaderProps {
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

export function PilotHeader({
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
}: PilotHeaderProps) {
  return (
    <header className="flex shrink-0 items-center justify-between gap-2 border-b border-[#2c2c2c] bg-[#151515] px-3 py-2.5 text-[#f5f5f5]">
      <div className="flex min-w-0 items-center gap-1.5">
        <img
          src="/console/assets/brand/mark-inverse.svg"
          alt=""
          className="h-4 w-4 shrink-0"
        />
        <span className="shrink-0 text-xs font-semibold">Pilot</span>
        <span
          className={cn(
            'shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-medium',
            isLlmEnabled
              ? 'border-[#3a3a3a] bg-[#222222] text-[#f5f5f5]'
              : 'border-[#4a4a4a] bg-[#2a2a2a] text-[#e5e5e5]',
          )}
        >
          {modePillLabel}
        </span>
        <span className="max-w-[84px] truncate rounded-full border border-[#3a3a3a] bg-[#222222] px-2 py-0.5 text-[10px] font-medium text-[#d4d4d4]">
          {activeViewLabel}
        </span>
        {attachedTarget && (
          <span className="inline-flex max-w-[108px] items-center gap-1 rounded-full border border-[#3a3a3a] bg-[#2c2c2c] px-2 py-0.5 font-mono-gamja text-[10px] text-[#f5f5f5]">
            <span className="truncate">{attachedTarget.id}</span>
            <button
              type="button"
              onClick={onClearAttachedTarget}
              aria-label="Detach target"
              className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full text-[#b3b3b3] hover:text-[#f5f5f5]"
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
          className="inline-flex h-7 items-center gap-1 rounded-md border border-[#3a3a3a] bg-[#222222] px-2 text-[11px] font-medium text-[#f5f5f5] transition-gamja-fast hover:bg-[#2c2c2c] disabled:opacity-50"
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
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[#b3b3b3] transition-gamja-fast hover:bg-[#222222] hover:text-[#f5f5f5]"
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
    <div className="shrink-0 border-b border-[#e7e7e7] bg-[#f5f5f5] px-3 py-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <span className="text-[10px] font-semibold tracking-wide text-[#595959] uppercase">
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
                className="h-6 px-2 text-[11px]"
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
            'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono-gamja text-[10px] font-medium tabular-nums',
            breaker.tripped
              ? 'border-[#fecaca] bg-[#fef2f2] text-[#991b1b]'
              : 'border-[#e7e7e7] bg-[#ffffff] text-[#3a3a3a]',
          )}
        >
          <span>{t('decision_ai.breaker_label', undefined, locale)}</span>
          <span>{`${breaker.count} / ${breaker.limit}`}</span>
        </span>
      </div>
      {modeError && (
        <div className="mt-1 text-[10px] text-[#991b1b]">{modeError}</div>
      )}
    </div>
  );
}
