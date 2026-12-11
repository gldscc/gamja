import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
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
            <FormField label={t('autorag.policy_id', undefined, locale)} className="space-y-1">
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={form.policyId}
                  onChange={(e) => onPatch({ policyId: e.target.value })}
                  placeholder="docs-bm25"
                  className="font-code text-xs"
                />
              )}
            </FormField>

            <div className="grid grid-cols-2 gap-3">
              <FormField label={t('autorag.bucket', undefined, locale)} className="space-y-1">
                {({ id }) => (
                  <Input
                    id={id}
                    required
                    value={form.sourceBucket}
                    onChange={(e) => onPatch({ sourceBucket: e.target.value })}
                    placeholder="knowledge-base"
                    className="font-code text-xs"
                  />
                )}
              </FormField>
              <FormField label={t('autorag.prefix', undefined, locale)} className="space-y-1">
                {({ id }) => (
                  <>
                    {/* A text input silently removes pasted line breaks before validation. */}
                    <textarea
                      id={id}
                      rows={1}
                      value={form.prefixFilter}
                      onChange={(e) => onPatch({ prefixFilter: e.target.value })}
                      placeholder="docs/"
                      aria-invalid={prefixHasControlChars}
                      aria-describedby={
                        prefixHasControlChars ? `${id}-hint ${id}-error` : `${id}-hint`
                      }
                      className="flex h-8 w-full resize-none rounded-lg border border-line bg-surface px-3 py-1.5 font-code text-xs text-ink placeholder:text-subtle focus:border-ink focus:outline-none"
                    />
                    <p id={`${id}-hint`} className="text-xs text-muted">
                      {t(
                        'autorag.prefix_hint',
                        'Spaces are literal. Leave empty for the whole bucket.',
                        locale,
                      )}
                    </p>
                    {prefixHasControlChars && (
                      <p id={`${id}-error`} role="alert" className="text-xs text-danger-strong">
                        {t(
                          'autorag.prefix_control_chars',
                          'Prefix must not contain control characters (including tabs or line breaks).',
                          locale,
                        )}
                      </p>
                    )}
                  </>
                )}
              </FormField>
            </div>

            <FormField label={t('autorag.table', undefined, locale)} className="space-y-1">
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={form.targetTable}
                  onChange={(e) => onPatch({ targetTable: e.target.value })}
                  placeholder="rag_chunks"
                  className="font-code text-xs"
                />
              )}
            </FormField>

            <FormField label={t('autorag.mode', undefined, locale)} className="space-y-1">
              {(control) => (
                <Select
                  value={form.ragMode}
                  onValueChange={(v) => onPatch({ ragMode: v === 'hybrid' ? 'hybrid' : 'bm25' })}
                >
                  <SelectTrigger {...control}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="bm25">
                      {t('autorag.mode_bm25', undefined, locale)}
                    </SelectItem>
                    <SelectItem value="hybrid">
                      {t('autorag.mode_hybrid', undefined, locale)}
                    </SelectItem>
                  </SelectContent>
                </Select>
              )}
            </FormField>

            <div className="grid grid-cols-2 gap-3">
              <FormField label={t('autorag.chunk_tokens', undefined, locale)} className="space-y-1">
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={16}
                    max={4096}
                    value={form.chunkTokens}
                    onChange={(e) => onPatch({ chunkTokens: e.target.value })}
                    className="font-code text-xs tabular-nums"
                  />
                )}
              </FormField>
              <FormField label={t('autorag.overlap', undefined, locale)} className="space-y-1">
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={0}
                    max={4095}
                    value={form.chunkOverlap}
                    onChange={(e) => onPatch({ chunkOverlap: e.target.value })}
                    className="font-code text-xs tabular-nums"
                  />
                )}
              </FormField>
            </div>

            {form.ragMode === 'hybrid' && (
              <DenseEmbedFields form={form} locale={locale} onPatch={onPatch} />
            )}

            <FormField
              label={t('autorag.enabled', undefined, locale)}
              className="flex items-center justify-between space-y-0 pt-1"
            >
              {(control) => (
                <Switch
                  {...control}
                  checked={form.enabled}
                  onCheckedChange={(enabled) => onPatch({ enabled })}
                />
              )}
            </FormField>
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
