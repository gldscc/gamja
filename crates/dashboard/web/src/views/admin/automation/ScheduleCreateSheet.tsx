import * as React from 'react';
import { saveBackupSchedule } from '@/components/admin/adminApi';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { ApiError } from '@/lib/api';

export interface ScheduleCreateSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  csrfToken: string;
  onSaved: () => Promise<void>;
}

export function ScheduleCreateSheet({
  open,
  onOpenChange,
  csrfToken,
  onSaved,
}: ScheduleCreateSheetProps) {
  const { toast } = useToast();
  const [schedId, setSchedId] = React.useState('');
  const [schedDataset, setSchedDataset] = React.useState('');
  const [schedIntervalSecs, setSchedIntervalSecs] = React.useState('3600');
  const [schedKeepLast, setSchedKeepLast] = React.useState('24');
  const [schedMaxAgeSecs, setSchedMaxAgeSecs] = React.useState('604800');
  const [busy, setBusy] = React.useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!schedId.trim() || !schedDataset.trim()) return;
    setBusy(true);
    try {
      await saveBackupSchedule(
        {
          schedule_id: schedId.trim(),
          dataset: schedDataset.trim(),
          interval_secs: Math.max(60, Number(schedIntervalSecs) || 3600),
          keep_last: Math.max(1, Number(schedKeepLast) || 24),
          max_age_secs: Math.max(60, Number(schedMaxAgeSecs) || 604800),
          enabled: true,
        },
        csrfToken,
      );
      toast(`Saved schedule ${schedId.trim()}`, 'success');
      onOpenChange(false);
      setSchedId('');
      setSchedDataset('');
      await onSaved();
    } catch (err) {
      toast(
        err instanceof ApiError ? `Save failed (${err.status})` : 'Failed to save schedule',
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
          <SheetTitle>Add Snapshot Schedule</SheetTitle>
          <SheetDescription>Configure automated dataset snapshots and retention TTL.</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-[#161616]">Schedule ID</label>
              <Input
                required
                value={schedId}
                onChange={(e) => setSchedId(e.target.value)}
                placeholder="hourly-prod-datasets"
                className="font-mono-gamja"
              />
            </div>
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-[#161616]">Dataset</label>
              <Input
                required
                value={schedDataset}
                onChange={(e) => setSchedDataset(e.target.value)}
                placeholder="prod-tables"
                className="font-mono-gamja"
              />
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Interval (s)</label>
                <Input
                  type="number"
                  min={60}
                  value={schedIntervalSecs}
                  onChange={(e) => setSchedIntervalSecs(e.target.value)}
                  className="font-mono-gamja tabular-nums"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Keep Last</label>
                <Input
                  type="number"
                  min={1}
                  value={schedKeepLast}
                  onChange={(e) => setSchedKeepLast(e.target.value)}
                  className="font-mono-gamja tabular-nums"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Max Age (s)</label>
                <Input
                  type="number"
                  min={60}
                  value={schedMaxAgeSecs}
                  onChange={(e) => setSchedMaxAgeSecs(e.target.value)}
                  className="font-mono-gamja tabular-nums"
                />
              </div>
            </div>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? 'Saving...' : 'Save Schedule'}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
