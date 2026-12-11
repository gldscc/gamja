import * as React from 'react';
import { DOCK_CLASS } from '@/components/shared/notifications';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { cn } from '@/lib/utils';
import type { PilotMessage } from './pilotTypes';

interface MessageListProps {
  messages: readonly PilotMessage[];
  loading: boolean;
  locale: Locale;
  scrollEndRef: React.RefObject<HTMLDivElement | null>;
}

const MessageRow = React.memo(function MessageRow({ msg }: { msg: PilotMessage }) {
  return (
    <div
      data-pilot-message-id={msg.id}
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
          <span className="px-1 font-code text-2xs text-subtle">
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
  );
});

export const MessageList = React.memo(function MessageList({
  messages,
  loading,
  locale,
  scrollEndRef,
}: MessageListProps) {
  return (
    <div
      className={cn(
        DOCK_CLASS.panelMessages,
        'min-h-0 flex-1 space-y-3 overflow-y-auto bg-canvas p-3.5',
      )}
    >
      {messages.length === 0 ? (
        <p className="px-1 pt-1 text-xs text-subtle">
          {t('autopilot.empty_conversation', undefined, locale)}
        </p>
      ) : (
        messages.map((msg) => <MessageRow key={msg.id} msg={msg} />)
      )}
      {loading && (
        <div className="flex items-start">
          <div className="rounded-xl border border-line bg-surface px-3 py-2 text-xs text-muted">
            {t('pilot.analyzing_cluster', undefined, locale)}
          </div>
        </div>
      )}
      <div ref={scrollEndRef} />
    </div>
  );
});
