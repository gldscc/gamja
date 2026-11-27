import * as React from 'react';
import { Send, X } from 'lucide-react';
import type { WorkspaceKind } from '@/components/layout/ConsoleShell';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ApiError, askAutopilot } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AutopilotContext, AutopilotStatus, Locale } from '@/lib/types';
import { cn } from '@/lib/utils';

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

export function PilotWidget({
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
}: PilotWidgetProps) {
  const [messages, setMessages] = React.useState<PilotMessage[]>([]);
  const [suggestedFromServer, setSuggestedFromServer] = React.useState<string[]>([]);
  const [input, setInput] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const scrollEndRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    scrollEndRef.current?.scrollIntoView?.({ behavior: 'smooth' });
  }, [messages, open]);

  const isConnectedAndConfigured = Boolean(
    autopilotStatus &&
      (autopilotStatus.configured ?? autopilotStatus.enabled) &&
      autopilotStatus.enabled !== false,
  );

  if (workspace !== 'admin' || !isAdmin || !isConnectedAndConfigured) {
    return null;
  }

  const pendingCards = (autopilotStatus?.cards ?? []).filter((c) => c.status === 'pending');
  const pendingCount = pendingCards.length;

  const confirmVerb = locale === 'ko' ? '승인' : 'confirm';
  const suggestedChips = Array.from(
    new Set([
      ...(attachedTarget ? [`Inspect ${attachedTarget.id}`] : []),
      ...pendingCards.slice(0, 2).map((c) => `${confirmVerb} ${c.card_id}`),
      ...suggestedFromServer,
      'Diagnose high tail latency',
      'Check durability & scrub status',
    ]),
  );

  async function sendPrompt(promptText: string) {
    const trimmed = promptText.trim();
    if (!trimmed || busy) return;

    const userMsg: PilotMessage = {
      id: `u-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      role: 'user',
      text: trimmed,
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setBusy(true);

    try {
      const reply = await askAutopilot(trimmed, csrfToken, attachedTarget);
      if (Array.isArray(reply.suggested_prompts)) {
        setSuggestedFromServer(reply.suggested_prompts.filter((p) => typeof p === 'string' && p.trim().length > 0));
      }
      const assistantMsg: PilotMessage = {
        id: `a-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        role: 'assistant',
        text: reply.answer || '-',
        model: reply.model_used,
        escalated: reply.escalated_to_deep,
        steps: reply.steps_taken,
        auditSeq: reply.audit_seq ?? null,
        decisionStatus: reply.decision_status ?? null,
      };
      setMessages((prev) => [...prev, assistantMsg]);
      onAfterAction();
    } catch (err) {
      const errorText =
        err instanceof ApiError
          ? `Pilot request failed (${err.status}).`
          : 'Pilot request unavailable.';
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          role: 'assistant',
          text: errorText,
        },
      ]);
    } finally {
      setBusy(false);
    }
  }

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void sendPrompt(input);
  }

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
          {pendingCount > 0 && (
            <span className="inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-[#f5f5f5] px-1.5 font-mono-gamja text-[11px] font-semibold text-[#151515] tabular-nums">
              {pendingCount}
            </span>
          )}
        </button>
      </div>
    );
  }

  return (
    <section
      aria-label={t('autopilot.title', undefined, locale)}
      className="fixed right-3 bottom-3 z-40 flex h-[min(560px,calc(100vh-1.5rem))] w-[min(392px,calc(100vw-1.5rem))] flex-col overflow-hidden rounded-xl border border-[#e7e7e7] bg-[#ffffff] text-[#161616] shadow-2xl"
    >
      <header className="flex shrink-0 items-center justify-between gap-2 border-b border-[#2c2c2c] bg-[#151515] px-3.5 py-2.5 text-[#f5f5f5]">
        <div className="flex min-w-0 items-center gap-2">
          <img
            src="/console/assets/brand/mark-inverse.svg"
            alt=""
            className="h-4 w-4 shrink-0"
          />
          <span className="text-xs font-semibold">Pilot</span>
          <span className="truncate rounded-full border border-[#3a3a3a] bg-[#222222] px-2 py-0.5 text-[10px] font-medium text-[#d4d4d4]">
            {activeViewLabel}
          </span>
          {attachedTarget && (
            <span className="inline-flex max-w-[140px] items-center gap-1 rounded-full border border-[#3a3a3a] bg-[#2c2c2c] px-2 py-0.5 font-mono-gamja text-[10px] text-[#f5f5f5]">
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

        <button
          type="button"
          onClick={() => onOpenChange(false)}
          aria-label="Close Pilot"
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[#b3b3b3] transition-gamja-fast hover:bg-[#222222] hover:text-[#f5f5f5]"
        >
          <X className="h-4 w-4" />
        </button>
      </header>

      <div className="flex-1 space-y-3 overflow-y-auto bg-[#fafafa] p-3.5">
        {messages.length === 0 ? (
          <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs text-[#595959]">
            {t('autopilot.ask_placeholder', undefined, locale)}
          </div>
        ) : (
          messages.map((msg) => (
            <div
              key={msg.id}
              className={cn(
                'flex flex-col gap-1',
                msg.role === 'user' ? 'items-end' : 'items-start',
              )}
            >
              <div
                className={cn(
                  'max-w-[88%] rounded-xl px-3 py-2 text-xs leading-relaxed whitespace-pre-wrap',
                  msg.role === 'user'
                    ? 'bg-[#161616] text-[#f5f5f5]'
                    : 'border border-[#e7e7e7] bg-[#ffffff] text-[#161616]',
                )}
              >
                {msg.text}
              </div>
              {msg.role === 'assistant' &&
                (msg.model || msg.auditSeq != null || msg.decisionStatus) && (
                  <span className="px-1 font-mono-gamja text-[10px] text-[#666666]">
                    {[
                      msg.model || null,
                      msg.escalated ? 'deep' : null,
                      typeof msg.steps === 'number' && msg.steps > 0 ? `${msg.steps} steps` : null,
                      msg.decisionStatus ? msg.decisionStatus : null,
                      msg.auditSeq != null ? `BLAKE3 #${msg.auditSeq}` : null,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </span>
                )}
            </div>
          ))
        )}
        {busy && (
          <div className="flex items-start">
            <div className="rounded-xl border border-[#e7e7e7] bg-[#ffffff] px-3 py-2 text-xs text-[#595959]">
              Analyzing cluster state...
            </div>
          </div>
        )}
        <div ref={scrollEndRef} />
      </div>

      <div className="shrink-0 space-y-2 border-t border-[#efefef] bg-[#ffffff] p-3">
        <div className="flex flex-wrap gap-1.5">
          {suggestedChips.slice(0, 4).map((chip) => (
            <button
              key={chip}
              type="button"
              disabled={busy}
              onClick={() => void sendPrompt(chip)}
              className="rounded-full border border-[#e7e7e7] bg-[#fafafa] px-2.5 py-1 text-[11px] font-medium text-[#161616] transition-gamja-fast hover:border-[#d4d4d4] hover:bg-[#f3f3f3] disabled:opacity-50"
            >
              {chip}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="flex items-center gap-2">
          <Input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={t('autopilot.ask_placeholder', undefined, locale)}
            aria-label={t('autopilot.ask_submit', undefined, locale)}
            disabled={busy}
            className="min-w-0 flex-1 text-xs"
          />
          <Button
            type="submit"
            variant="primary"
            size="icon"
            disabled={busy || !input.trim()}
            aria-label={t('autopilot.ask_submit', undefined, locale)}
          >
            <Send className="h-3.5 w-3.5" />
          </Button>
        </form>
      </div>
    </section>
  );
}
