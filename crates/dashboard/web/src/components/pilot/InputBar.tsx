import * as React from 'react';
import { CornerDownRight, Send } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

interface InputBarProps {
  suggestedChips: string[];
  input: string;
  disabled: boolean;
  locale: Locale;
  onInputChange: (value: string) => void;
  onSendPrompt: (text: string) => void;
}

export function InputBar({
  suggestedChips,
  input,
  disabled,
  locale,
  onInputChange,
  onSendPrompt,
}: InputBarProps) {
  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    onSendPrompt(input);
  }

  return (
    <div className="shrink-0 space-y-2 border-t border-line-soft bg-surface p-3">
      <div className="flex flex-col items-start">
        {suggestedChips.slice(0, 3).map((chip) => (
          <button
            key={chip}
            type="button"
            disabled={disabled}
            onClick={() => onSendPrompt(chip)}
            className="group inline-flex items-center gap-1.5 rounded-md px-1 py-0.5 text-xs text-muted transition-gamja-fast hover:text-ink disabled:opacity-50"
          >
            <CornerDownRight className="h-3 w-3 text-subtle transition-gamja-fast group-hover:translate-x-0.5 group-hover:text-ink" />
            {chip}
          </button>
        ))}
      </div>

      <form onSubmit={handleSubmit} className="flex items-center gap-2">
        <Input
          value={input}
          onChange={(e) => onInputChange(e.target.value)}
          placeholder={t('autopilot.ask_placeholder', undefined, locale)}
          aria-label={t('autopilot.ask_submit', undefined, locale)}
          disabled={disabled}
          className="min-w-0 flex-1 text-xs"
        />
        <Button
          type="submit"
          variant="primary"
          size="icon"
          disabled={disabled || !input.trim()}
          aria-label={t('autopilot.ask_submit', undefined, locale)}
        >
          <Send className="h-3.5 w-3.5" />
        </Button>
      </form>
    </div>
  );
}
