import * as React from 'react';
import { Plus, Search } from 'lucide-react';
import { AdminBranchPanel } from '@/components/admin/AdminBranchPanel';
import { AdminProjectionPanel } from '@/components/admin/AdminProjectionPanel';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { StatusPill } from '@/components/admin/StatusPill';
import { VectorWorkbench } from '@/components/admin/VectorWorkbench';
import {
  loadIlmPolicies,
  loadNodeSnapshotSafe,
  loadQuotas,
  saveIlmPolicy,
  saveQuota,
} from '@/components/admin/adminApi';
import type {
  AdminViewsSharedProps,
  IlmPolicy,
  TenantQuota,
} from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ApiError } from '@/lib/api';
import { byteText, compact, number } from '@/lib/format';
import type { Snapshot } from '@/lib/types';

export function DataView({
  snapshot,
  csrfToken,
  onOpenDetail,
  onTriggerAdminOp,
}: AdminViewsSharedProps) {
  const { toast } = useToast();
  const [tab, setTab] = React.useState<'tables' | 'storage'>('tables');
  const [tableQuery, setTableQuery] = React.useState('');
  const [tablePage, setTablePage] = React.useState(1);
  const [tablePageSize, setTablePageSize] = React.useState(5);

  const [nodeSnap, setNodeSnap] = React.useState<Snapshot | null>(null);
  const [spaceKind, setSpaceKind] = React.useState<'all' | 'bucket' | 'share' | 'registry'>('all');
  const [spacePage, setSpacePage] = React.useState(1);
  const [spacePageSize, setSpacePageSize] = React.useState(5);

  const [quotas, setQuotas] = React.useState<TenantQuota[]>([]);
  const [quotaPage, setQuotaPage] = React.useState(1);
  const [quotaPageSize, setQuotaPageSize] = React.useState(5);
  const [quotaSheetOpen, setQuotaSheetOpen] = React.useState(false);
  const [qTenant, setQTenant] = React.useState('');
  const [qSoftGiB, setQSoftGiB] = React.useState('50');
  const [qHardGiB, setQHardGiB] = React.useState('100');
  const [qMaxIops, setQMaxIops] = React.useState('10000');
  const [qMaxBwMBs, setQMaxBwMBs] = React.useState('500');
  const [qBusy, setQBusy] = React.useState(false);

  const [ilmPolicies, setIlmPolicies] = React.useState<IlmPolicy[]>([]);
  const [ilmPage, setIlmPage] = React.useState(1);
  const [ilmPageSize, setIlmPageSize] = React.useState(5);
  const [ilmSheetOpen, setIlmSheetOpen] = React.useState(false);
  const [ilmPolicyId, setIlmPolicyId] = React.useState('');
  const [ilmDataset, setIlmDataset] = React.useState('');
  const [ilmPrefix, setIlmPrefix] = React.useState('logs/');
  const [ilmAction, setIlmAction] = React.useState<'transition_cold' | 'expire'>('transition_cold');
  const [ilmDays, setIlmDays] = React.useState('30');
  const [ilmBusy, setIlmBusy] = React.useState(false);

  const refreshOps = React.useCallback(async () => {
    const [snapRes, quotaRes, ilmRes] = await Promise.allSettled([
      loadNodeSnapshotSafe(),
      loadQuotas(),
      loadIlmPolicies(),
    ]);
    if (snapRes.status === 'fulfilled' && snapRes.value) setNodeSnap(snapRes.value);
    if (quotaRes.status === 'fulfilled') setQuotas(quotaRes.value);
    if (ilmRes.status === 'fulfilled') setIlmPolicies(ilmRes.value);
  }, []);

  React.useEffect(() => {
    void refreshOps();
  }, [refreshOps, snapshot.captured_at_ms]);

  const filteredTables = React.useMemo(() => {
    const q = tableQuery.trim().toLowerCase();
    return snapshot.tables.filter((tbl) => !q || (tbl.name ?? '').toLowerCase().includes(q));
  }, [snapshot.tables, tableQuery]);
  const pagedTables = paginateSlice(filteredTables, tablePage, tablePageSize);

  const spaces = nodeSnap?.storage_usage ?? [];
  const filteredSpaces = React.useMemo(
    () => spaces.filter((sp) => spaceKind === 'all' || sp.kind === spaceKind),
    [spaces, spaceKind],
  );
  const pagedSpaces = paginateSlice(filteredSpaces, spacePage, spacePageSize);
  const pagedQuotas = paginateSlice(quotas, quotaPage, quotaPageSize);
  const pagedIlm = paginateSlice(ilmPolicies, ilmPage, ilmPageSize);

  const usageSummary = nodeSnap?.storage_usage_summary;
  const tm = snapshot.table_telemetry;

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
      await refreshOps();
    } catch (err) {
      toast(err instanceof ApiError ? `Quota save failed (${err.status})` : 'Quota save failed', 'error');
    } finally {
      setQBusy(false);
    }
  }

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
      await refreshOps();
    } catch (err) {
      toast(err instanceof ApiError ? `ILM save failed (${err.status})` : 'ILM save failed', 'error');
    } finally {
      setIlmBusy(false);
    }
  }

  return (
    <div className="space-y-4">
    <Tabs value={tab} onValueChange={(v) => setTab(v as 'tables' | 'storage')}>
      <TabsList>
        <TabsTrigger value="tables">Tables & Vector</TabsTrigger>
        <TabsTrigger value="storage">S3 · CSI · Registry</TabsTrigger>
      </TabsList>

      <TabsContent value="tables" className="space-y-4">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Card>
            <CardContent className="p-4">
              <div className="text-xs text-[#595959]">Tables</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {number(snapshot.tables.length)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="text-xs text-[#595959]">Vector Segments</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {number(tm?.vector_segments)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="text-xs text-[#595959]">Recall R@10</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {tm?.vector_recall_ratio != null
                  ? `${number(tm.vector_recall_ratio * 100, 1)}%`
                  : '-'}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="text-xs text-[#595959]">CDC Pending</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {compact(tm?.cdc_events_pending)}
              </div>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader className="flex-wrap">
            <CardTitle>Tables Inventory</CardTitle>
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#666666]" />
              <Input
                value={tableQuery}
                onChange={(e) => {
                  setTableQuery(e.target.value);
                  setTablePage(1);
                }}
                placeholder="Search tables..."
                className="pl-8"
                aria-label="Search tables"
              />
            </div>
          </CardHeader>

          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Table</TableHead>
                  <TableHead>Primary Key</TableHead>
                  <TableHead>Partitions</TableHead>
                  <TableHead>Indexes (Vec/GSI)</TableHead>
                  <TableHead>Items / Size</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedTables.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                      No tables registered.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedTables.rows.map((tbl) => (
                    <TableRow
                      key={tbl.table_id}
                      className="cursor-pointer"
                      onClick={() => onOpenDetail({ kind: 'table', table: tbl })}
                    >
                      <TableCell className="font-mono-gamja font-semibold">{tbl.name}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {tbl.partition_key.name} ({tbl.partition_key.kind})
                        {tbl.sort_key ? ` / ${tbl.sort_key.name}` : ''}
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {number(tbl.partition_count)} (e{number(tbl.directory_epoch)})
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums text-xs">
                        {tbl.vector_indexes.length} vec · {tbl.gsi_count} gsi · {tbl.payload_indexes.length} payload
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums text-xs">
                        {compact(tbl.metrics.item_count)} / {byteText(tbl.metrics.total_bytes)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div
                          className="inline-flex items-center gap-1.5"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() =>
                              onTriggerAdminOp({
                                action: 'table_split_partition',
                                table: tbl.name,
                                partition_id: tbl.partitions[0]?.partition_id ?? 1,
                                expected_epoch: tbl.directory_epoch,
                              })
                            }
                          >
                            Split
                          </Button>
                          {tbl.vector_indexes.length > 0 && (
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() =>
                                onTriggerAdminOp({
                                  action: 'table_compact_vectors',
                                  table: tbl.name,
                                  index_name: tbl.vector_indexes[0].name,
                                })
                              }
                            >
                              Compact
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={filteredTables.length}
              page={pagedTables.window.page}
              pageSize={tablePageSize}
              onPageChange={setTablePage}
              onPageSizeChange={setTablePageSize}
              ariaLabel="Tables pagination"
            />
          </div>
        </Card>

        <VectorWorkbench tables={snapshot.tables} csrfToken={csrfToken} />
      </TabsContent>

      <TabsContent value="storage" className="space-y-4">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
          <Card>
            <CardContent className="p-3.5">
              <div className="text-xs text-[#595959]">S3 Buckets</div>
              <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
                {byteText(usageSummary?.bucket_logical_bytes)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-xs text-[#595959]">Tables</div>
              <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
                {byteText(tm?.total_bytes)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-xs text-[#595959]">CSI Volumes</div>
              <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
                {byteText(nodeSnap?.volume.committed_bytes)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-xs text-[#595959]">OCI Registry</div>
              <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
                {byteText(usageSummary?.registry_logical_bytes)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-xs text-[#595959]">NFS / WebDAV</div>
              <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
                {byteText(usageSummary?.share_logical_bytes)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-xs text-[#595959]">Total Logical</div>
              <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
                {byteText(usageSummary?.total_logical_bytes)}
              </div>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader className="flex-wrap">
            <CardTitle>6-in-1 Storage Spaces</CardTitle>
            <Select
              value={spaceKind}
              onValueChange={(v) => {
                setSpaceKind(v as 'all' | 'bucket' | 'share' | 'registry');
                setSpacePage(1);
              }}
            >
              <SelectTrigger className="w-[160px]" aria-label="Space kind filter">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Kinds</SelectItem>
                <SelectItem value="bucket">S3 Buckets</SelectItem>
                <SelectItem value="share">File Shares</SelectItem>
                <SelectItem value="registry">OCI Registry</SelectItem>
              </SelectContent>
            </Select>
          </CardHeader>
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Kind</TableHead>
                  <TableHead>Logical</TableHead>
                  <TableHead>Stored</TableHead>
                  <TableHead>Items</TableHead>
                  <TableHead>Mode</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedSpaces.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                      No storage spaces provisioned.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedSpaces.rows.map((sp) => (
                    <TableRow key={`${sp.kind}-${sp.id}`}>
                      <TableCell className="font-mono-gamja font-medium">{sp.name}</TableCell>
                      <TableCell className="font-mono-gamja text-xs uppercase">{sp.kind}</TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {byteText(sp.logical_bytes)}
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {byteText(sp.stored_bytes)}
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {number(sp.item_count)}
                      </TableCell>
                      <TableCell>
                        <StatusPill
                          state={sp.read_only ? 'cordoned' : 'active'}
                          label={sp.read_only ? 'Read-Only' : 'Read/Write'}
                        />
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={filteredSpaces.length}
              page={pagedSpaces.window.page}
              pageSize={spacePageSize}
              onPageChange={setSpacePage}
              onPageSizeChange={setSpacePageSize}
              ariaLabel="Storage spaces pagination"
            />
          </div>
        </Card>

        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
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
        </div>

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
      </TabsContent>
    </Tabs>
    <AdminBranchPanel
      csrfToken={csrfToken}
      defaultScopeKind={tab === 'tables' ? 'table' : 'bucket'}
      refreshSignal={snapshot.captured_at_ms}
    />
    <AdminProjectionPanel
      csrfToken={csrfToken}
      refreshSignal={snapshot.captured_at_ms}
    />
    <AutoRagPanel
      scope="admin"
      csrfToken={csrfToken}
      refreshSignal={snapshot.captured_at_ms}
    />
    </div>
  );
}
