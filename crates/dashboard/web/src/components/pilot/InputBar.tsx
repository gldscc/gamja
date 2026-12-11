import * as React from 'react';
import { CornerDownRight, Send } from 'lucide-react';
import { IconButton } from '@/components/ui/icon-button';
import { Input } from '@/components/ui/input';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

interface InputBarProps {
  suggestedChips: string[];
  disabled: boolean;
  locale: Locale;
  onSendPrompt: (text: string) => void;
}

export const InputBar = React.memo(function InputBar({
  suggestedChips,
  disabled,
  locale,
  onSendPrompt,
}: InputBarProps) {
  const [input, setInput] = React.useState('');

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || disabled) return;
    setInput('');
    onSendPrompt(trimmed);
  }

  function handleChipClick(chip: string) {
    if (disabled) return;
    setInput('');
    onSendPrompt(chip);
  }

  return (
    <div className="shrink-0 space-y-2 border-t border-line-soft bg-surface p-3">
      <div className="flex flex-col items-start">
        {suggestedChips.slice(0, 3).map((chip) => (
          <button
            key={chip}
            type="button"
            disabled={disabled}
            onClick={() => handleChipClick(chip)}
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
          onChange={(e) => setInput(e.target.value)}
          placeholder={t('autopilot.ask_placeholder', undefined, locale)}
          aria-label={t('autopilot.ask_submit', undefined, locale)}
          disabled={disabled}
          className="min-w-0 flex-1 text-xs"
        />
        <IconButton
          icon={Send}
          label={t('autopilot.ask_submit', undefined, locale)}
          type="submit"
          variant="primary"
          size="md"
          disabled={disabled || !input.trim()}
        />
      </form>
    </div>
  );
});
