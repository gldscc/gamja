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
import { getOpsDoctor, getOpsPreflight } from '@/lib/api';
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
    <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-2.5">
      <div className="text-[#595959]">{label}</div>
      <div className={`mt-0.5 font-mono-gamja font-semibold ${valueClassName}`}>{value}</div>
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
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState('');
  const diagGuardRef = React.useRef<{ seq: number; controller: AbortController | null }>({
    seq: 0,
    controller: null,
  });

  const cancelDiagnostics = React.useCallback(() => {
    diagGuardRef.current.seq += 1;
    diagGuardRef.current.controller?.abort();
    diagGuardRef.current.controller = null;
  }, []);

  const runDiagnostics = React.useCallback(async () => {
    diagGuardRef.current.controller?.abort();
    const controller = new AbortController();
    const seq = ++diagGuardRef.current.seq;
    diagGuardRef.current.controller = controller;
    const isCurrent = () => seq === diagGuardRef.current.seq && !controller.signal.aborted;

    setLoading(true);
    setError('');
    try {
      const [docRes, preRes] = await Promise.all([
        getOpsDoctor({ signal: controller.signal }),
        getOpsPreflight({ signal: controller.signal }).catch((err) => {
          if (isAbortError(err) || controller.signal.aborted) throw err;
          return null;
        }),
      ]);
      if (!isCurrent()) return;
      setDoctor(docRes);
      setPreflight(preRes);
    } catch (err) {
      if (!isCurrent() || isAbortError(err)) return;
      setError('Diagnostics unavailable.');
    } finally {
      if (isCurrent()) {
        setLoading(false);
      }
    }
  }, []);

  React.useEffect(() => {
    if (open) {
      void runDiagnostics();
    } else {
      cancelDiagnostics();
    }
    return () => cancelDiagnostics();
  }, [open, runDiagnostics, cancelDiagnostics]);

  const checks: DoctorCheckItem[] = doctor?.checks ?? preflight?.checks ?? [];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Stethoscope className="h-4 w-4 text-[#595959]" />
            <span>Cluster Doctor & Preflight</span>
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-3">
          {doctor && (
            <div className="grid grid-cols-4 gap-2 text-center text-xs">
              <DoctorSummaryTile
                label="Overall"
                value={doctor.overall}
                valueClassName="uppercase text-[#161616]"
              />
              <DoctorSummaryTile
                label="Pass"
                value={doctor.passed}
                valueClassName="tabular-nums text-[#161616]"
              />
              <DoctorSummaryTile
                label="Warn"
                value={doctor.warned}
                valueClassName="tabular-nums text-[#92400e]"
              />
              <DoctorSummaryTile
                label="Fail"
                value={doctor.failed}
                valueClassName="tabular-nums text-[#991b1b]"
              />
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
              {error}
            </div>
          )}

          <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
            {loading && checks.length === 0 ? (
              <div className="py-6 text-center text-xs text-[#595959]">Running diagnostics...</div>
            ) : checks.length === 0 ? (
              <div className="py-6 text-center text-xs text-[#595959]">No checks returned.</div>
            ) : (
              checks.map((item) => (
                <div
                  key={item.id}
                  className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {item.status === 'pass' ? (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#15803d]" />
                      ) : item.status === 'warn' ? (
                        <AlertCircle className="h-3.5 w-3.5 shrink-0 text-[#b45309]" />
                      ) : (
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#b91c1c]" />
                      )}
                      <span className="font-mono-gamja font-semibold text-[#161616]">
                        {item.id}
                      </span>
                    </div>
                    <span className="font-mono-gamja text-[11px] uppercase text-[#595959]">
                      {item.category}
                    </span>
                  </div>
                  <div className="mt-1 text-[#161616]">{item.summary}</div>
                  {item.remediation && (
                    <div className="mt-1 font-mono-gamja text-[11px] text-[#595959]">
                      {item.remediation}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        <DialogFooter>
          <Button variant="secondary" size="sm" onClick={() => void runDiagnostics()} disabled={loading}>
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Re-run</span>
          </Button>
          <Button variant="primary" size="sm" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
