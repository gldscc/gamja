import { t } from '@/lib/i18n';
import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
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
import { ApiError, upsertHook } from '@/lib/api';
import type { HookPreset, HookSeverity } from '@/lib/types';

export function HookCreateSheet({
  open,
  onOpenChange,
  csrfToken,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  csrfToken: string;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [id, setId] = React.useState('');
  const [name, setName] = React.useState('');
  const [preset, setPreset] = React.useState<HookPreset>('webhook');
  const [severity, setSeverity] = React.useState<HookSeverity>('warning');
  const [url, setUrl] = React.useState('');
  const [eventFilter, setEventFilter] = React.useState('');
  const [dedupSecs, setDedupSecs] = React.useState('60');
  const [secret, setSecret] = React.useState('');
  const [enabled, setEnabled] = React.useState(true);
  const [busy, setBusy] = React.useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!id.trim() || !name.trim() || !url.trim()) return;
    setBusy(true);
    try {
      const eventTypes = eventFilter
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      await upsertHook(
        {
          id: id.trim(),
          name: name.trim(),
          preset,
          url: url.trim(),
          enabled,
          dedup_window_secs: Math.max(0, Number(dedupSecs) || 0),
          ...(secret.trim() ? { secret: secret.trim() } : {}),
          filter: {
            event_types: eventTypes,
            min_severity: severity,
            subjects: [],
          },
        },
        csrfToken,
      );
      toast(t('hooks.toast_saved', { name: name.trim() }), 'success');
      setId('');
      setName('');
      setUrl('');
      setEventFilter('');
      setSecret('');
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('common.save_failed_status', { status: err.status })
          : t('hooks.toast_save_failed'),
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t('hooks.add_title')}</SheetTitle>
          <SheetDescription>{t('hooks.add_desc')}</SheetDescription>
        </SheetHeader>

        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-id" className="block text-xs font-medium text-ink">
                {t('hooks.hook_id')}
              </label>
              <Input
                id="hook-sheet-id"
                required
                maxLength={128}
                value={id}
                onChange={(e) => setId(e.target.value)}
                placeholder="ops-pagerduty-primary"
                className="font-code"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-name" className="block text-xs font-medium text-ink">
                {t('hooks.display_name')}
              </label>
              <Input
                id="hook-sheet-name"
                required
                maxLength={128}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Primary Ops Escalation"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-ink">{t('hooks.provider_preset')}</label>
                <Select value={preset} onValueChange={(v) => setPreset(v as HookPreset)}>
                  <SelectTrigger aria-label={t('hooks.preset_label')}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="webhook">Webhook (HMAC)</SelectItem>
                    <SelectItem value="slack">Slack</SelectItem>
                    <SelectItem value="discord">Discord</SelectItem>
                    <SelectItem value="teams">Teams</SelectItem>
                    <SelectItem value="pager_duty">PagerDuty</SelectItem>
                    <SelectItem value="opsgenie">Opsgenie</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-ink">{t('hooks.min_severity')}</label>
                <Select value={severity} onValueChange={(v) => setSeverity(v as HookSeverity)}>
                  <SelectTrigger aria-label={t('hooks.min_severity_label')}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="info">{t('hooks.severity_info')}</SelectItem>
                    <SelectItem value="warning">{t('hooks.severity_warning')}</SelectItem>
                    <SelectItem value="critical">{t('hooks.severity_critical')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-url" className="block text-xs font-medium text-ink">
                {t('hooks.destination_url')}
              </label>
              <Input
                id="hook-sheet-url"
                type="url"
                required
                maxLength={2048}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://hooks.example.com/services/..."
                className="font-code"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-events" className="block text-xs font-medium text-ink">
                {t('hooks.event_filter')}
              </label>
              <Input
                id="hook-sheet-events"
                value={eventFilter}
                onChange={(e) => setEventFilter(e.target.value)}
                placeholder="io.gamja.node.fenced, io.gamja.scrub.mismatch"
                className="font-code"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label htmlFor="hook-sheet-dedup" className="block text-xs font-medium text-ink">
                  {t('hooks.dedup_window')}
                </label>
                <Input
                  id="hook-sheet-dedup"
                  type="number"
                  min={0}
                  max={86400}
                  value={dedupSecs}
                  onChange={(e) => setDedupSecs(e.target.value)}
                  className="font-code tabular-nums"
                />
              </div>

              <div className="flex items-end justify-between rounded-lg border border-line px-3 py-2">
                <span className="text-xs font-medium text-ink">{t('hooks.enabled')}</span>
                <Switch checked={enabled} onCheckedChange={setEnabled} aria-label={t('hooks.enabled_label')} />
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-secret" className="block text-xs font-medium text-ink">
                {t('hooks.hmac_secret')}
              </label>
              <Input
                id="hook-sheet-secret"
                type="password"
                autoComplete="new-password"
                maxLength={1024}
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder={t('hooks.secret_placeholder')}
              />
            </div>
          </SheetBody>

          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
              {t('op.cancel')}
            </Button>
            <Button type="submit" variant="primary" loading={busy}>
              {t('hooks.save_hook')}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
