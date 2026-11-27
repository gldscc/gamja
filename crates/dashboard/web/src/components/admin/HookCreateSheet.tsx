import * as React from 'react';
import { useToast } from '@/components/shared/ToastProvider';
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
      toast(`Saved hook ${name.trim()}`, 'success');
      setId('');
      setName('');
      setUrl('');
      setEventFilter('');
      setSecret('');
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast(err instanceof ApiError ? `Save failed (${err.status})` : 'Failed to save hook', 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>Add Alert Hook</SheetTitle>
          <SheetDescription>
            Configure CloudEvents webhook or messaging sink with HMAC signing and deduplication.
          </SheetDescription>
        </SheetHeader>

        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-id" className="block text-xs font-medium text-[#161616]">
                Hook ID
              </label>
              <Input
                id="hook-sheet-id"
                required
                maxLength={128}
                value={id}
                onChange={(e) => setId(e.target.value)}
                placeholder="ops-pagerduty-primary"
                className="font-mono-gamja"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-name" className="block text-xs font-medium text-[#161616]">
                Display Name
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
                <label className="block text-xs font-medium text-[#161616]">Provider Preset</label>
                <Select value={preset} onValueChange={(v) => setPreset(v as HookPreset)}>
                  <SelectTrigger aria-label="Hook preset">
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
                <label className="block text-xs font-medium text-[#161616]">Minimum Severity</label>
                <Select value={severity} onValueChange={(v) => setSeverity(v as HookSeverity)}>
                  <SelectTrigger aria-label="Minimum severity">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="info">Info</SelectItem>
                    <SelectItem value="warning">Warning</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-url" className="block text-xs font-medium text-[#161616]">
                Destination URL
              </label>
              <Input
                id="hook-sheet-url"
                type="url"
                required
                maxLength={2048}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://hooks.example.com/services/..."
                className="font-mono-gamja"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-events" className="block text-xs font-medium text-[#161616]">
                Event Filter (comma-separated, empty = all)
              </label>
              <Input
                id="hook-sheet-events"
                value={eventFilter}
                onChange={(e) => setEventFilter(e.target.value)}
                placeholder="io.gamja.node.fenced, io.gamja.scrub.mismatch"
                className="font-mono-gamja"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label htmlFor="hook-sheet-dedup" className="block text-xs font-medium text-[#161616]">
                  Dedup Window (secs)
                </label>
                <Input
                  id="hook-sheet-dedup"
                  type="number"
                  min={0}
                  max={86400}
                  value={dedupSecs}
                  onChange={(e) => setDedupSecs(e.target.value)}
                  className="font-mono-gamja tabular-nums"
                />
              </div>

              <div className="flex items-end justify-between rounded-lg border border-[#e7e7e7] px-3 py-2">
                <span className="text-xs font-medium text-[#161616]">Enabled</span>
                <Switch checked={enabled} onCheckedChange={setEnabled} aria-label="Hook enabled" />
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hook-sheet-secret" className="block text-xs font-medium text-[#161616]">
                HMAC Secret
              </label>
              <Input
                id="hook-sheet-secret"
                type="password"
                autoComplete="new-password"
                maxLength={1024}
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="Optional signing secret"
              />
            </div>
          </SheetBody>

          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? 'Saving...' : 'Save Hook'}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
