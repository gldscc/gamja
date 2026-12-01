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

export interface UserWebhookCreateSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  saving: boolean;
  locale: Locale;
  onSubmit: (input: CreateUserWebhookInput) => Promise<boolean>;
}

export function UserWebhookCreateSheet({
  open,
  onOpenChange,
  saving,
  locale,
  onSubmit,
}: UserWebhookCreateSheetProps) {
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
          <SheetTitle>Add Webhook</SheetTitle>
          <SheetDescription>Subscribe to S3, Table CDC, or OCI Registry events.</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <FormField label="Webhook ID">
              <Input
                required
                value={hookId}
                onChange={(e) => setHookId(e.target.value)}
                placeholder="rag-ingest-hook"
                className="font-mono-gamja"
              />
            </FormField>

            <FormField label="Display Name">
              <Input
                required
                value={hookName}
                onChange={(e) => setHookName(e.target.value)}
                placeholder="RAG Pipeline Trigger"
              />
            </FormField>

            <FormField label="Provider Preset">
              <Select value={preset} onValueChange={(v) => setPreset(v as HookPreset)}>
                <SelectTrigger aria-label="Webhook provider preset">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="webhook">Webhook (HMAC)</SelectItem>
                  <SelectItem value="slack">Slack</SelectItem>
                  <SelectItem value="discord">Discord</SelectItem>
                </SelectContent>
              </Select>
            </FormField>

            <FormField label="Destination URL">
              <Input
                type="url"
                required
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://hooks.example.com/events"
                className="font-mono-gamja"
              />
            </FormField>

            <FormField label="Event Filter" className="space-y-2">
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
                      className="font-mono-gamja text-[11px]"
                    >
                      {evName}
                    </Button>
                  );
                })}
              </div>
              <Input
                value={eventFilter}
                onChange={(e) => setEventFilter(e.target.value)}
                placeholder="object.created, table.item.*"
                className="font-mono-gamja text-xs"
              />
            </FormField>

            <div className="grid grid-cols-2 gap-3">
              <FormField label="Dedup (secs)">
                <Input
                  type="number"
                  min={0}
                  max={86400}
                  value={dedupSecs}
                  onChange={(e) => setDedupSecs(e.target.value)}
                  className="font-mono-gamja tabular-nums"
                />
              </FormField>
              <div className="flex items-end justify-between rounded-lg border border-[#e7e7e7] px-3 py-2">
                <span className="text-xs font-medium text-[#161616]">Enabled</span>
                <Switch checked={enabled} onCheckedChange={setEnabled} aria-label="Webhook enabled" />
              </div>
            </div>

            <FormField label="HMAC Secret">
              <Input
                type="password"
                autoComplete="new-password"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="Optional signing secret"
              />
            </FormField>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" disabled={saving}>
              {saving ? 'Saving...' : 'Save Webhook'}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
