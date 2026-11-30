import type { WorkspaceKind } from '@/components/layout/ConsoleShell';
import type {
  AutopilotContext,
  AutopilotStatus,
  Locale,
  Tier2ApprovalMode,
} from '@/lib/types';

export interface PilotMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  model?: string | null;
  escalated?: boolean;
  steps?: number;
  auditSeq?: number | null;
  decisionStatus?: string | null;
}

export interface PilotWidgetProps {
  workspace: WorkspaceKind;
  isAdmin: boolean;
  autopilotStatus: AutopilotStatus | null;
  activeViewLabel: string;
  attachedTarget: AutopilotContext | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onClearAttachedTarget: () => void;
  onAfterAction: () => void;
  csrfToken: string;
  locale: Locale;
}

export function isAutopilotActive(status: AutopilotStatus | null): boolean {
  if (!status || status.enabled === false) return false;
  return Boolean(status.native_decision_enabled || status.configured || status.enabled);
}

export function formatTierLabel(tier: string): string {
  if (tier === 'tier0_read_only') return 'Tier 0';
  if (tier === 'tier1_safe_autonomous') return 'Tier 1';
  if (tier === 'tier2_human_approval_required') return 'Tier 2';
  return tier;
}

export function normalizeTier2Mode(raw?: string | null): Tier2ApprovalMode {
  if (raw === 'advisory' || raw === 'manual_only' || raw === 'auto_approve') {
    return raw;
  }
  return 'auto_approve';
}

export function prescriptionStatusClass(status: string): string {
  if (status === 'pending_approval') {
    return 'border-[#fde68a] bg-[#fffbeb] text-[#92400e]';
  }
  if (
    status === 'rolled_back' ||
    status === 'failed' ||
    status === 'denied_by_policy' ||
    status === 'rejected'
  ) {
    return 'border-[#fecaca] bg-[#fef2f2] text-[#991b1b]';
  }
  if (status === 'executed' || status === 'approved') {
    return 'border-[#d4d4d4] bg-[#f3f3f3] text-[#161616]';
  }
  return 'border-[#e7e7e7] bg-[#fafafa] text-[#595959]';
}
