import { t } from '@/lib/i18n';
import * as React from 'react';
import { saveBackupSchedule } from '@/components/admin/adminApi';
import { FormField } from '@/components/shared/FormField';
import { useToast } from '@/components/shared/notifications';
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
      toast(t('schedules.toast_saved', { id: schedId.trim() }), 'success');
      onOpenChange(false);
      setSchedId('');
      setSchedDataset('');
      await onSaved();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('common.save_failed_status', { status: err.status })
          : t('schedules.toast_save_failed'),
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
          <SheetTitle>{t('schedules.add_title')}</SheetTitle>
          <SheetDescription>{t('schedules.add_desc')}</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <FormField label={t('schedules.schedule_id')}>
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={schedId}
                  onChange={(e) => setSchedId(e.target.value)}
                  placeholder="hourly-prod-datasets"
                  className="font-code"
                />
              )}
            </FormField>
            <FormField label={t('schedules.dataset')}>
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={schedDataset}
                  onChange={(e) => setSchedDataset(e.target.value)}
                  placeholder="prod-tables"
                  className="font-code"
                />
              )}
            </FormField>
            <div className="grid grid-cols-3 gap-3">
              <FormField label={t('schedules.interval_s')}>
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={60}
                    value={schedIntervalSecs}
                    onChange={(e) => setSchedIntervalSecs(e.target.value)}
                    className="font-code tabular-nums"
                  />
                )}
              </FormField>
              <FormField label={t('schedules.keep_last')}>
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={1}
                    value={schedKeepLast}
                    onChange={(e) => setSchedKeepLast(e.target.value)}
                    className="font-code tabular-nums"
                  />
                )}
              </FormField>
              <FormField label={t('schedules.max_age_s')}>
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={60}
                    value={schedMaxAgeSecs}
                    onChange={(e) => setSchedMaxAgeSecs(e.target.value)}
                    className="font-code tabular-nums"
                  />
                )}
              </FormField>
            </div>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              {t('op.cancel')}
            </Button>
            <Button type="submit" variant="primary" loading={busy}>
              {t('schedules.save')}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
