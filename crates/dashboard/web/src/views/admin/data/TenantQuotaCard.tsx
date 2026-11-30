import * as React from 'react';
import { Plus } from 'lucide-react';
import { saveQuota } from '@/components/admin/adminApi';
import type { TenantQuota } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError } from '@/lib/api';
import { byteText, number } from '@/lib/format';

interface TenantQuotaCardProps {
  quotas: TenantQuota[];
  csrfToken: string;
  onSaved: () => Promise<void>;
}

export function TenantQuotaCard({
  quotas,
  csrfToken,
  onSaved,
}: TenantQuotaCardProps) {
  const { toast } = useToast();
  const [quotaPage, setQuotaPage] = React.useState(1);
  const [quotaPageSize, setQuotaPageSize] = React.useState(5);
  const [quotaSheetOpen, setQuotaSheetOpen] = React.useState(false);
  const [qTenant, setQTenant] = React.useState('');
  const [qSoftGiB, setQSoftGiB] = React.useState('50');
  const [qHardGiB, setQHardGiB] = React.useState('100');
  const [qMaxIops, setQMaxIops] = React.useState('10000');
  const [qMaxBwMBs, setQMaxBwMBs] = React.useState('500');
  const [qBusy, setQBusy] = React.useState(false);

  const pagedQuotas = paginateSlice(quotas, quotaPage, quotaPageSize);

  async function handleSaveQuota(e: React.FormEvent) {
    e.preventDefault();
    if (!qTenant.trim()) return;
    setQBusy(true);
    try {
      const gib = 1024 * 1024 * 1024;
      const mb = 1000 * 1000;
      await saveQuota(
        {
          tenant_id: qTenant.trim(),
          soft_bytes: Math.max(0, Number(qSoftGiB) || 0) * gib,
          hard_bytes: Math.max(0, Number(qHardGiB) || 0) * gib,
          max_iops: Math.max(0, Number(qMaxIops) || 0),
          max_bandwidth_bps: Math.max(0, Number(qMaxBwMBs) || 0) * mb,
          warn_at_pct: 80,
        },
        csrfToken,
      );
      toast(`Saved quota for ${qTenant.trim()}`, 'success');
      setQuotaSheetOpen(false);
      setQTenant('');
      await onSaved();
    } catch (err) {
      toast(err instanceof ApiError ? `Quota save failed (${err.status})` : 'Quota save failed', 'error');
    } finally {
      setQBusy(false);
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>Tenant Quotas</CardTitle>
          <Button size="sm" variant="primary" onClick={() => setQuotaSheetOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            <span>Set Quota</span>
          </Button>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Tenant</TableHead>
                <TableHead>Soft / Hard</TableHead>
                <TableHead>Max IOPS</TableHead>
                <TableHead>Max BW</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedQuotas.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-6 text-center text-xs text-[#666666]">
                    No tenant quotas configured.
                  </TableCell>
                </TableRow>
              ) : (
                pagedQuotas.rows.map((q) => (
                  <TableRow key={q.tenant_id}>
                    <TableCell className="font-mono-gamja font-medium">{q.tenant_id}</TableCell>
                    <TableCell className="font-mono-gamja tabular-nums text-xs">
                      {byteText(q.soft_bytes)} / {byteText(q.hard_bytes)}
                    </TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {number(q.max_iops)}
                    </TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {byteText(q.max_bandwidth_bps, true)}/s
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={quotas.length}
            page={pagedQuotas.window.page}
            pageSize={quotaPageSize}
            onPageChange={setQuotaPage}
            onPageSizeChange={setQuotaPageSize}
            ariaLabel="Tenant quotas pagination"
          />
        </div>
      </Card>

      <Sheet open={quotaSheetOpen} onOpenChange={setQuotaSheetOpen}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>Set Tenant Quota</SheetTitle>
            <SheetDescription>Enforce Soft/Hard byte caps, IOPS, and bandwidth limits.</SheetDescription>
          </SheetHeader>
          <form onSubmit={handleSaveQuota} className="flex flex-1 flex-col overflow-hidden">
            <SheetBody className="space-y-4">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#161616]">Tenant ID</label>
                <Input
                  required
                  value={qTenant}
                  onChange={(e) => setQTenant(e.target.value)}
                  placeholder="acme-prod"
                  className="font-mono-gamja"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">Soft Limit (GiB)</label>
                  <Input
                    type="number"
                    min={0}
                    value={qSoftGiB}
                    onChange={(e) => setQSoftGiB(e.target.value)}
                    className="font-mono-gamja tabular-nums"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">Hard Limit (GiB)</label>
                  <Input
                    type="number"
                    min={0}
                    value={qHardGiB}
                    onChange={(e) => setQHardGiB(e.target.value)}
                    className="font-mono-gamja tabular-nums"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">Max IOPS</label>
                  <Input
                    type="number"
                    min={0}
                    value={qMaxIops}
                    onChange={(e) => setQMaxIops(e.target.value)}
                    className="font-mono-gamja tabular-nums"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#161616]">Max BW (MB/s)</label>
                  <Input
                    type="number"
                    min={0}
                    value={qMaxBwMBs}
                    onChange={(e) => setQMaxBwMBs(e.target.value)}
                    className="font-mono-gamja tabular-nums"
                  />
                </div>
              </div>
            </SheetBody>
            <SheetFooter>
              <Button type="button" variant="ghost" onClick={() => setQuotaSheetOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={qBusy}>
                {qBusy ? 'Saving...' : 'Save Quota'}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>
    </>
  );
}
