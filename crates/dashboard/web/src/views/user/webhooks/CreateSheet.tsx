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
import type { HookPreset, Locale } from '@/lib/types';
import type { CreateUserWebhookInput } from './useUserWebhooks';

const PRESET_EVENTS = [
  'object.created',
  'object.deleted',
  'table.item.*',
  'registry.image.pushed',
] as const;

export interface CreateSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  saving: boolean;
  locale: Locale;
  onSubmit: (input: CreateUserWebhookInput) => Promise<boolean>;
}

export function CreateSheet({ open, onOpenChange, saving, locale, onSubmit }: CreateSheetProps) {
  const [hookId, setHookId] = React.useState('');
  const [hookName, setHookName] = React.useState('');
  const [preset, setPreset] = React.useState<HookPreset>('webhook');
  const [url, setUrl] = React.useState('');
  const [eventFilter, setEventFilter] = React.useState('object.created, object.deleted');
  const [secret, setSecret] = React.useState('');
  const [dedupSecs, setDedupSecs] = React.useState('30');
  const [enabled, setEnabled] = React.useState(true);

  const activeTokens = React.useMemo(
    () =>
      new Set(
        eventFilter
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    [eventFilter],
  );

  function toggleEventToken(evName: string) {
    const tokens = eventFilter
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const next = tokens.includes(evName)
      ? tokens.filter((item) => item !== evName)
      : [...tokens, evName];
    setEventFilter(next.join(', '));
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const ok = await onSubmit({
      id: hookId,
      name: hookName,
      preset,
      url,
      eventFilter,
      secret,
      dedupSecs,
      enabled,
    });
    if (ok) {
      onOpenChange(false);
      setHookId('');
      setHookName('');
      setUrl('');
      setSecret('');
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t('webhooks.add_title', undefined, locale)}</SheetTitle>
          <SheetDescription>{t('webhooks.add_desc', undefined, locale)}</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <FormField label={t('webhooks.field_id', undefined, locale)}>
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={hookId}
                  onChange={(e) => setHookId(e.target.value)}
                  placeholder="rag-ingest-hook"
                  className="font-code"
                />
              )}
            </FormField>

            <FormField label={t('webhooks.field_name', undefined, locale)}>
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={hookName}
                  onChange={(e) => setHookName(e.target.value)}
                  placeholder="RAG Pipeline Trigger"
                />
              )}
            </FormField>

            <FormField label={t('webhooks.field_preset', undefined, locale)}>
              {(control) => (
                <Select value={preset} onValueChange={(v) => setPreset(v as HookPreset)}>
                  <SelectTrigger {...control}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="webhook">
                      {t('webhooks.preset_webhook', undefined, locale)}
                    </SelectItem>
                    <SelectItem value="slack">Slack</SelectItem>
                    <SelectItem value="discord">Discord</SelectItem>
                  </SelectContent>
                </Select>
              )}
            </FormField>

            <FormField label={t('webhooks.field_url', undefined, locale)}>
              {({ id }) => (
                <Input
                  id={id}
                  type="url"
                  required
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://hooks.example.com/events"
                  className="font-code"
                />
              )}
            </FormField>

            <fieldset>
              <legend className="sr-only">{t('webhooks.field_filter', undefined, locale)}</legend>
              <FormField
                label={t('webhooks.field_filter', undefined, locale)}
                className="space-y-2"
              >
                {({ id }) => (
                  <>
                    <div className="flex flex-wrap gap-1.5">
                      {PRESET_EVENTS.map((evName) => {
                        const active = activeTokens.has(evName);
                        return (
                          <Button
                            key={evName}
                            type="button"
                            size="sm"
                            variant={active ? 'primary' : 'secondary'}
                            onClick={() => toggleEventToken(evName)}
                            className="font-code text-2xs"
                          >
                            {evName}
                          </Button>
                        );
                      })}
                    </div>
                    <Input
                      id={id}
                      value={eventFilter}
                      onChange={(e) => setEventFilter(e.target.value)}
                      placeholder="object.created, table.item.*"
                      className="font-code text-xs"
                    />
                  </>
                )}
              </FormField>
            </fieldset>

            <div className="grid grid-cols-2 gap-3">
              <FormField label={t('webhooks.field_dedup', undefined, locale)}>
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={0}
                    max={86400}
                    value={dedupSecs}
                    onChange={(e) => setDedupSecs(e.target.value)}
                    className="font-code tabular-nums"
                  />
                )}
              </FormField>
              <FormField
                label={t('webhooks.enabled', undefined, locale)}
                className="flex items-end justify-between space-y-0 rounded-lg border border-line px-3 py-2"
              >
                {(control) => (
                  <Switch {...control} checked={enabled} onCheckedChange={setEnabled} />
                )}
              </FormField>
            </div>

            <FormField label={t('webhooks.field_secret', undefined, locale)}>
              {({ id }) => (
                <Input
                  id={id}
                  type="password"
                  autoComplete="new-password"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={t('webhooks.secret_ph', undefined, locale)}
                />
              )}
            </FormField>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" loading={saving}>
              {t('webhooks.save', undefined, locale)}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
