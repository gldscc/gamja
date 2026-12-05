import * as React from 'react';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { cn } from '@/lib/utils';
import type { PilotMessage } from './pilotTypes';

interface MessageListProps {
  messages: PilotMessage[];
  loading: boolean;
  locale: Locale;
  scrollEndRef: React.RefObject<HTMLDivElement | null>;
}

export function MessageList({
  messages,
  loading,
  locale,
  scrollEndRef,
}: MessageListProps) {
  return (
    <div className="flex-1 space-y-3 overflow-y-auto bg-canvas p-3.5">
      {messages.length === 0 ? (
        <div className="rounded-lg border border-line bg-surface p-3 text-xs text-muted">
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
                  ? 'bg-ink text-rail-ink'
                  : 'border border-line bg-surface text-ink',
              )}
            >
              {msg.text}
            </div>
            {msg.role === 'assistant' &&
              (msg.model || msg.auditSeq != null || msg.decisionStatus) && (
                <span className="px-1 font-mono-gamja text-2xs text-subtle">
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
      {loading && (
        <div className="flex items-start">
          <div className="rounded-xl border border-line bg-surface px-3 py-2 text-xs text-muted">
            Analyzing cluster state...
          </div>
        </div>
      )}
      <div ref={scrollEndRef} />
    </div>
  );
}
