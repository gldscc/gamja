import * as React from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { DenseEmbedFields } from './DenseEmbedFields';
import type { AutoRagFormState } from './autoRagForm';

export interface AutoRagPolicySheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  form: AutoRagFormState;
  onPatch: (patch: Partial<AutoRagFormState>) => void;
  locale: Locale;
  busy: boolean;
  onSubmit: (event: React.FormEvent) => void;
}

export function AutoRagPolicySheet({
  open,
  onOpenChange,
  form,
  onPatch,
  locale,
  busy,
  onSubmit,
}: AutoRagPolicySheetProps) {
  const prefixId = React.useId();
  // Rust's char::is_control uses the Unicode Control (Cc) category.
  const prefixHasControlChars = /\p{Cc}/u.test(form.prefixFilter);
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t('autorag.sheet_title', undefined, locale)}</SheetTitle>
          <SheetDescription>{t('autorag.sheet_desc', undefined, locale)}</SheetDescription>
        </SheetHeader>
        <form
          onSubmit={(event) => {
            if (prefixHasControlChars) {
              event.preventDefault();
              return;
            }
            onSubmit(event);
          }}
          className="flex flex-1 flex-col overflow-hidden"
        >
          <SheetBody className="space-y-3.5">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-ink">
                {t('autorag.policy_id', undefined, locale)}
              </label>
              <Input
                required
                value={form.policyId}
                onChange={(e) => onPatch({ policyId: e.target.value })}
                placeholder="docs-bm25"
                className="font-code text-xs"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-ink">
                  {t('autorag.bucket', undefined, locale)}
                </label>
                <Input
                  required
                  value={form.sourceBucket}
                  onChange={(e) => onPatch({ sourceBucket: e.target.value })}
                  placeholder="knowledge-base"
                  className="font-code text-xs"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={prefixId} className="block text-xs font-medium text-ink">
                  {t('autorag.prefix', undefined, locale)}
                </label>
                {/* A text input silently removes pasted line breaks before validation. */}
                <textarea
                  id={prefixId}
                  rows={1}
                  value={form.prefixFilter}
                  onChange={(e) => onPatch({ prefixFilter: e.target.value })}
                  placeholder="docs/"
                  aria-invalid={prefixHasControlChars}
                  aria-describedby={
                    prefixHasControlChars
                      ? `${prefixId}-hint ${prefixId}-error`
                      : `${prefixId}-hint`
                  }
                  className="flex h-8 w-full resize-none rounded-lg border border-line bg-surface px-3 py-1.5 font-code text-xs text-ink placeholder:text-subtle focus:border-ink focus:outline-none"
                />
                <p id={`${prefixId}-hint`} className="text-xs text-muted">
                  {t(
                    'autorag.prefix_hint',
                    'Spaces are literal. Leave empty for the whole bucket.',
                    locale,
                  )}
                </p>
                {prefixHasControlChars && (
                  <p id={`${prefixId}-error`} role="alert" className="text-xs text-danger-strong">
                    {t(
                      'autorag.prefix_control_chars',
                      'Prefix must not contain control characters (including tabs or line breaks).',
                      locale,
                    )}
                  </p>
                )}
              </div>
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-ink">
                {t('autorag.table', undefined, locale)}
              </label>
              <Input
                required
                value={form.targetTable}
                onChange={(e) => onPatch({ targetTable: e.target.value })}
                placeholder="rag_chunks"
                className="font-code text-xs"
              />
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-ink">
                {t('autorag.mode', undefined, locale)}
              </label>
              <Select
                value={form.ragMode}
                onValueChange={(v) => onPatch({ ragMode: v === 'hybrid' ? 'hybrid' : 'bm25' })}
              >
                <SelectTrigger aria-label={t('autorag.mode', undefined, locale)}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="bm25">{t('autorag.mode_bm25', undefined, locale)}</SelectItem>
                  <SelectItem value="hybrid">
                    {t('autorag.mode_hybrid', undefined, locale)}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-ink">
                  {t('autorag.chunk_tokens', undefined, locale)}
                </label>
                <Input
                  type="number"
                  min={16}
                  max={4096}
                  value={form.chunkTokens}
                  onChange={(e) => onPatch({ chunkTokens: e.target.value })}
                  className="font-code text-xs tabular-nums"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-ink">
                  {t('autorag.overlap', undefined, locale)}
                </label>
                <Input
                  type="number"
                  min={0}
                  max={4095}
                  value={form.chunkOverlap}
                  onChange={(e) => onPatch({ chunkOverlap: e.target.value })}
                  className="font-code text-xs tabular-nums"
                />
              </div>
            </div>

            {form.ragMode === 'hybrid' && (
              <DenseEmbedFields form={form} locale={locale} onPatch={onPatch} />
            )}

            <div className="flex items-center justify-between pt-1">
              <span className="text-xs font-medium text-ink">
                {t('autorag.enabled', undefined, locale)}
              </span>
              <Switch
                checked={form.enabled}
                onCheckedChange={(enabled) => onPatch({ enabled })}
                aria-label={t('autorag.enabled', undefined, locale)}
              />
            </div>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" disabled={busy || prefixHasControlChars}>
              {t('autorag.save', undefined, locale)}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
