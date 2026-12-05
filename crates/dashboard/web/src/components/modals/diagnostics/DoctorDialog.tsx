import * as React from 'react';
import { AlertCircle, CheckCircle2, RefreshCw, ShieldAlert, Stethoscope } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { getOpsDoctor, getOpsPreflight } from '@/lib/api';
import { t } from '@/lib/i18n';
import { isAbortError } from '@/lib/polling';
import type { DoctorCheckItem, DoctorReport, PreflightReport } from '@/lib/types';

function DoctorSummaryTile({
  label,
  value,
  valueClassName,
}: {
  label: string;
  value: string | number;
  valueClassName: string;
}) {
  return (
    <div className="rounded-lg border border-line bg-canvas p-2.5">
      <div className="text-muted">{label}</div>
      <div className={`mt-0.5 tabular-nums font-semibold ${valueClassName}`}>{value}</div>
    </div>
  );
}

export function DoctorDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [doctor, setDoctor] = React.useState<DoctorReport | null>(null);
  const [preflight, setPreflight] = React.useState<PreflightReport | null>(null);
  const diagAction = useAsyncAction({
    mapError: () => t('doctor.unavailable'),
  });
  const { run: runDiagAction, reset: resetDiagAction } = diagAction;
  const loading = diagAction.loading;
  const error = diagAction.error;

  const runDiagnostics = React.useCallback(async () => {
    const res = await runDiagAction(async (signal) => {
      const [docRes, preRes] = await Promise.all([
        getOpsDoctor({ signal }),
        getOpsPreflight({ signal }).catch((err) => {
          if (isAbortError(err) || signal.aborted) throw err;
          return null;
        }),
      ]);
      return { docRes, preRes };
    });
    if (res.ok) {
      setDoctor(res.value.docRes);
      setPreflight(res.value.preRes);
    }
  }, [runDiagAction]);

  React.useEffect(() => {
    if (open) {
      void runDiagnostics();
    } else {
      resetDiagAction();
    }
    return () => resetDiagAction();
  }, [open, runDiagnostics, resetDiagAction]);

  const checks: DoctorCheckItem[] = doctor?.checks ?? preflight?.checks ?? [];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Stethoscope className="h-4 w-4 text-muted" />
            <span>{t('doctor.title')}</span>
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-3">
          {doctor && (
            <div className="grid grid-cols-4 gap-2 text-center text-xs">
              <DoctorSummaryTile
                label={t('doctor.overall')}
                value={doctor.overall}
                valueClassName="uppercase text-ink"
              />
              <DoctorSummaryTile
                label={t('doctor.pass')}
                value={doctor.passed}
                valueClassName="tabular-nums text-ink"
              />
              <DoctorSummaryTile
                label={t('doctor.warn')}
                value={doctor.warned}
                valueClassName="tabular-nums text-warn-strong"
              />
              <DoctorSummaryTile
                label={t('doctor.fail')}
                value={doctor.failed}
                valueClassName="tabular-nums text-danger-strong"
              />
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong">
              {error}
            </div>
          )}

          <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
            {loading && checks.length === 0 ? (
              <div className="py-6 text-center text-xs text-muted">{t('doctor.running')}</div>
            ) : checks.length === 0 ? (
              <div className="py-6 text-center text-xs text-muted">{t('doctor.no_checks')}</div>
            ) : (
              checks.map((item) => (
                <div
                  key={item.id}
                  className="rounded-lg border border-line bg-surface p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {item.status === 'pass' ? (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-success" />
                      ) : item.status === 'warn' ? (
                        <AlertCircle className="h-3.5 w-3.5 shrink-0 text-warn-ink" />
                      ) : (
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-danger" />
                      )}
                      <span className="font-code font-semibold text-ink">
                        {item.id}
                      </span>
                    </div>
                    <span className="font-code text-2xs uppercase text-muted">
                      {item.category}
                    </span>
                  </div>
                  <div className="mt-1 text-ink">{item.summary}</div>
                  {item.remediation && (
                    <div className="mt-1 text-2xs text-muted">
                      {item.remediation}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        <DialogFooter>
          <Button variant="secondary" size="sm" onClick={() => void runDiagnostics()} disabled={loading} icon={RefreshCw}>
            {t('doctor.rerun')}
          </Button>
          <Button variant="primary" size="sm" onClick={() => onOpenChange(false)}>
            {t('common.close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
