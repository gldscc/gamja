import * as React from 'react';
import { Plus } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { saveIlmPolicy } from '@/components/admin/adminApi';
import type { IlmPolicy } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError } from '@/lib/api';

interface IlmPolicyCardProps {
  ilmPolicies: IlmPolicy[];
  csrfToken: string;
  onSaved: () => Promise<void>;
}

export function IlmPolicyCard({
  ilmPolicies,
  csrfToken,
  onSaved,
}: IlmPolicyCardProps) {
  const { toast } = useToast();
  const [ilmPage, setIlmPage] = React.useState(1);
  const [ilmPageSize, setIlmPageSize] = React.useState(5);
  const [ilmSheetOpen, setIlmSheetOpen] = React.useState(false);
  const [ilmPolicyId, setIlmPolicyId] = React.useState('');
  const [ilmDataset, setIlmDataset] = React.useState('');
  const [ilmPrefix, setIlmPrefix] = React.useState('logs/');
  const [ilmAction, setIlmAction] = React.useState<'transition_cold' | 'expire'>('transition_cold');
  const [ilmDays, setIlmDays] = React.useState('30');
  const [ilmBusy, setIlmBusy] = React.useState(false);

  const pagedIlm = paginateSlice(ilmPolicies, ilmPage, ilmPageSize);

  async function handleSaveIlm(e: React.FormEvent) {
    e.preventDefault();
    if (!ilmPolicyId.trim() || !ilmDataset.trim()) return;
    setIlmBusy(true);
    try {
      const days = Math.max(1, Number(ilmDays) || 30);
      await saveIlmPolicy(
        {
          policy_id: ilmPolicyId.trim(),
          dataset: ilmDataset.trim(),
          updated_at_ms: Date.now(),
          rules: [
            {
              id: `${ilmPolicyId.trim()}-rule-1`,
              prefix: ilmPrefix.trim(),
              enabled: true,
              action:
                ilmAction === 'transition_cold'
                  ? { action: 'transition_cold', after_days: days }
                  : { action: 'expire', after_days: days },
            },
          ],
        },
        csrfToken,
      );
      toast(`Saved ILM policy ${ilmPolicyId.trim()}`, 'success');
      setIlmSheetOpen(false);
      setIlmPolicyId('');
      setIlmDataset('');
      await onSaved();
    } catch (err) {
      toast(err instanceof ApiError ? `ILM save failed (${err.status})` : 'ILM save failed', 'error');
    } finally {
      setIlmBusy(false);
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>ILM Lifecycle Policies</CardTitle>
          <Button size="sm" variant="primary" onClick={() => setIlmSheetOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            <span>Add ILM Policy</span>
          </Button>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Policy</TableHead>
                <TableHead>Dataset</TableHead>
                <TableHead>Rules</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedIlm.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-6 text-center text-xs text-[#666666]">
                    No ILM policies defined.
                  </TableCell>
                </TableRow>
              ) : (
                pagedIlm.rows.map((pol) => {
                  const rules = pol.rules ?? [];
                  const firstRule = pol.rules?.[0];
                  const actionLabel =
                    firstRule?.action?.action === 'transition_cold'
                      ? `TransitionCold (${firstRule.action.after_days}d)`
                      : firstRule?.action
                        ? `Expire (${firstRule.action.after_days}d)`
                        : '-';
                  return (
                    <TableRow key={pol.policy_id}>
                      <TableCell className="font-mono-gamja font-medium">
                        {pol.policy_id}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs">{pol.dataset}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {actionLabel} ({rules.length})
                      </TableCell>
                      <TableCell>
                        <StatusPill
                          state={rules.some((r) => r.enabled) ? 'enabled' : 'disabled'}
                        />
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={ilmPolicies.length}
            page={pagedIlm.window.page}
            pageSize={ilmPageSize}
            onPageChange={setIlmPage}
            onPageSizeChange={setIlmPageSize}
            ariaLabel="ILM policies pagination"
          />
        </div>
      </Card>

      <Sheet open={ilmSheetOpen} onOpenChange={setIlmSheetOpen}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>Add ILM Policy</SheetTitle>
            <SheetDescription>Configure TransitionCold or Expire lifecycle rules.</SheetDescription>
          </SheetHeader>
          <form onSubmit={handleSaveIlm} className="flex flex-1 flex-col overflow-hidden">
            <SheetBody className="space-y-4">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Policy ID</label>
                <Input
                  required
                  value={ilmPolicyId}
                  onChange={(e) => setIlmPolicyId(e.target.value)}
                  placeholder="logs-cold-tier"
                  className="font-mono-gamja"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Dataset / Bucket</label>
                <Input
                  required
                  value={ilmDataset}
                  onChange={(e) => setIlmDataset(e.target.value)}
                  placeholder="telemetry-bucket"
                  className="font-mono-gamja"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Prefix</label>
                <Input
                  value={ilmPrefix}
                  onChange={(e) => setIlmPrefix(e.target.value)}
                  placeholder="logs/"
                  className="font-mono-gamja"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">Action</label>
                  <Select
                    value={ilmAction}
                    onValueChange={(v) => setIlmAction(v as 'transition_cold' | 'expire')}
                  >
                    <SelectTrigger aria-label="ILM action">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="transition_cold">TransitionCold</SelectItem>
                      <SelectItem value="expire">Expire</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">After Days</label>
                  <Input
                    type="number"
                    min={1}
                    value={ilmDays}
                    onChange={(e) => setIlmDays(e.target.value)}
                    className="font-mono-gamja tabular-nums"
                  />
                </div>
              </div>
            </SheetBody>
            <SheetFooter>
              <Button type="button" variant="ghost" onClick={() => setIlmSheetOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={ilmBusy}>
                {ilmBusy ? 'Saving...' : 'Save Policy'}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>
    </>
  );
}
