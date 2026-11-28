import * as React from 'react';
import { GitBranch, GitCompare, GitMerge, Plus, Trash2 } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ApiError,
  createAdminBranch,
  deleteAdminBranch,
  diffAdminBranches,
  listAdminBranches,
  mergeAdminBranch,
} from '@/lib/api';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  BranchDiffEntry,
  BranchRef,
  BranchScopeKind,
  MergeStrategy,
} from '@/lib/types';

export interface AdminBranchPanelProps {
  csrfToken: string;
  defaultScopeKind?: BranchScopeKind;
  refreshSignal?: number;
}

export function AdminBranchPanel({
  csrfToken,
  defaultScopeKind = 'table',
  refreshSignal = 0,
}: AdminBranchPanelProps) {
  const { toast } = useToast();
  const [branches, setBranches] = React.useState<BranchRef[]>([]);
  const [scopeFilter, setScopeFilter] = React.useState<'all' | BranchScopeKind>('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [newBranchId, setNewBranchId] = React.useState('');
  const [newParent, setNewParent] = React.useState('main');
  const [newKind, setNewKind] = React.useState<BranchScopeKind>(defaultScopeKind);
  const [newTarget, setNewTarget] = React.useState('');
  const [newAsOf, setNewAsOf] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  const [diffSource, setDiffSource] = React.useState<BranchRef | null>(null);
  const [diffTarget, setDiffTarget] = React.useState('main');
  const [diffEntries, setDiffEntries] = React.useState<BranchDiffEntry[]>([]);
  const [diffLoading, setDiffLoading] = React.useState(false);

  const [mergeSource, setMergeSource] = React.useState<BranchRef | null>(null);
  const [mergeTarget, setMergeTarget] = React.useState('main');
  const [mergeStrategy, setMergeStrategy] = React.useState<MergeStrategy>('fail_on_conflict');

  const [deleteTarget, setDeleteTarget] = React.useState<BranchRef | null>(null);

  const loadBranches = React.useCallback(async () => {
    try {
      const list = await listAdminBranches();
      setBranches(list);
    } catch {
      setBranches([]);
    }
  }, []);

  React.useEffect(() => {
    void loadBranches();
  }, [loadBranches, refreshSignal]);

  const filtered = React.useMemo(
    () => branches.filter((b) => scopeFilter === 'all' || b.scope.kind === scopeFilter),
    [branches, scopeFilter],
  );
  const paged = paginateSlice(filtered, page, pageSize);

  async function handleCreate(event: React.FormEvent) {
    event.preventDefault();
    if (!newBranchId.trim() || !newTarget.trim() || busy) return;
    setBusy(true);
    try {
      const asOfNum = Number(newAsOf.trim());
      await createAdminBranch(
        {
          branch_id: newBranchId.trim(),
          ...(newParent !== 'main' ? { parent_branch: newParent } : {}),
          scope: { kind: newKind, target: newTarget.trim() },
          ...(newAsOf.trim() && Number.isFinite(asOfNum) && asOfNum > 0
            ? { as_of: { kind: 'timestamp_ms', value: Math.floor(asOfNum) } }
            : {}),
        },
        csrfToken,
      );
      toast(`Created branch ${newBranchId.trim()}`, 'success');
      setCreateOpen(false);
      setNewBranchId('');
      setNewTarget('');
      setNewAsOf('');
      await loadBranches();
    } catch (err) {
      toast(err instanceof ApiError ? `Branch create failed (${err.status})` : 'Branch create failed', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function runDiff(source: string, target: string) {
    setDiffLoading(true);
    try {
      const res = await diffAdminBranches({ source_branch: source, target_branch: target }, csrfToken);
      setDiffEntries(res.entries ?? []);
    } catch (err) {
      toast(err instanceof ApiError ? `Diff failed (${err.status})` : 'Diff failed', 'error');
      setDiffEntries([]);
    } finally {
      setDiffLoading(false);
    }
  }

  async function handleMerge(event: React.FormEvent) {
    event.preventDefault();
    if (!mergeSource || busy) return;
    setBusy(true);
    try {
      const report = await mergeAdminBranch(
        {
          source_branch: mergeSource.branch_id,
          target_branch: mergeTarget || 'main',
          strategy: mergeStrategy,
        },
        csrfToken,
      );
      toast(`Merged ${report.source_branch} into ${report.target_branch}`, 'success');
      setMergeSource(null);
      await loadBranches();
    } catch (err) {
      toast(err instanceof ApiError ? `Merge failed (${err.status})` : 'Merge failed', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete() {
    if (!deleteTarget || busy) return;
    setBusy(true);
    try {
      await deleteAdminBranch(deleteTarget.branch_id, csrfToken);
      toast(`Deleted branch ${deleteTarget.branch_id}`, 'success');
      setDeleteTarget(null);
      await loadBranches();
    } catch (err) {
      toast(err instanceof ApiError ? `Delete failed (${err.status})` : 'Delete failed', 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle className="flex items-center gap-2">
          <GitBranch className="h-4 w-4 text-[#595959]" />
          <span>{t('branches.title')}</span>
        </CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={scopeFilter}
            onValueChange={(v) => {
              setScopeFilter(v as 'all' | BranchScopeKind);
              setPage(1);
            }}
          >
            <SelectTrigger size="sm" className="w-[150px]" aria-label="Branch scope filter">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Scopes</SelectItem>
              <SelectItem value="table">Table</SelectItem>
              <SelectItem value="bucket">Bucket</SelectItem>
              <SelectItem value="volume">Volume</SelectItem>
              <SelectItem value="namespace">Namespace</SelectItem>
            </SelectContent>
          </Select>
          <Button size="sm" variant="primary" onClick={() => setCreateOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            <span>{t('branches.new')}</span>
          </Button>
        </div>
      </CardHeader>

      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('branches.branch_id')}</TableHead>
              <TableHead>{t('branches.scope_kind')}</TableHead>
              <TableHead>{t('branches.base_gen')}</TableHead>
              <TableHead>{t('branches.overlay_keys')}</TableHead>
              <TableHead>{t('branches.status')}</TableHead>
              <TableHead className="text-right">Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                  {t('branches.no_branches')}
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((b) => (
                <TableRow key={b.branch_id}>
                  <TableCell className="font-mono-gamja font-semibold">{b.branch_id}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {b.scope.kind}:{b.scope.target}
                  </TableCell>
                  <TableCell className="font-mono-gamja tabular-nums text-xs">
                    g{number(b.base_generation)}
                  </TableCell>
                  <TableCell className="font-mono-gamja tabular-nums text-xs">
                    {number(b.overlay_key_count)}
                  </TableCell>
                  <TableCell>
                    <StatusPill
                      state={b.status === 'active' ? 'active' : 'cordoned'}
                      label={b.status}
                    />
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          setDiffSource(b);
                          setDiffTarget('main');
                          void runDiff(b.branch_id, 'main');
                        }}
                      >
                        <GitCompare className="h-3.5 w-3.5" />
                        <span>{t('branches.diff')}</span>
                      </Button>
                      {b.status === 'active' && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => {
                            setMergeSource(b);
                            setMergeTarget('main');
                            setMergeStrategy('fail_on_conflict');
                          }}
                        >
                          <GitMerge className="h-3.5 w-3.5" />
                          <span>{t('branches.merge')}</span>
                        </Button>
                      )}
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                        onClick={() => setDeleteTarget(b)}
                        aria-label={`Delete branch ${b.branch_id}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="Branches pagination"
        />
      </div>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('branches.create_title')}</DialogTitle>
            <DialogDescription>Create an isolated zero-copy COW branch.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreate} className="space-y-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">{t('branches.branch_id')}</label>
              <Input
                required
                value={newBranchId}
                onChange={(e) => setNewBranchId(e.target.value)}
                placeholder="exp/rag-v2"
                className="font-mono-gamja text-xs"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">{t('branches.scope_kind')}</label>
                <Select value={newKind} onValueChange={(v) => setNewKind(v as BranchScopeKind)}>
                  <SelectTrigger aria-label="New branch scope kind">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="table">Table</SelectItem>
                    <SelectItem value="bucket">Bucket</SelectItem>
                    <SelectItem value="volume">Volume</SelectItem>
                    <SelectItem value="namespace">Namespace</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">{t('branches.scope_target')}</label>
                <Input
                  required
                  value={newTarget}
                  onChange={(e) => setNewTarget(e.target.value)}
                  placeholder="docs_rag"
                  className="font-mono-gamja text-xs"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">{t('branches.parent')}</label>
                <Select value={newParent} onValueChange={setNewParent}>
                  <SelectTrigger aria-label="New branch parent">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="main">main</SelectItem>
                    {branches
                      .filter((b) => b.status === 'active')
                      .map((b) => (
                        <SelectItem key={b.branch_id} value={b.branch_id}>
                          {b.branch_id}
                        </SelectItem>
                      ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">{t('branches.as_of')}</label>
                <Input
                  value={newAsOf}
                  onChange={(e) => setNewAsOf(e.target.value)}
                  placeholder={t('branches.as_of_placeholder')}
                  className="font-mono-gamja text-xs tabular-nums"
                />
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="secondary" onClick={() => setCreateOpen(false)}>
                {t('op.cancel')}
              </Button>
              <Button type="submit" variant="primary" disabled={busy || !newBranchId.trim() || !newTarget.trim()}>
                {t('user.create')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(diffSource)} onOpenChange={(o) => !o && setDiffSource(null)}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>
              {t('branches.diff')}: {diffSource?.branch_id} vs {diffTarget}
            </DialogTitle>
            <DialogDescription>O(|delta|) key differences against target branch.</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <Select
                value={diffTarget}
                onValueChange={(val) => {
                  setDiffTarget(val);
                  if (diffSource) void runDiff(diffSource.branch_id, val);
                }}
              >
                <SelectTrigger className="w-56 font-mono-gamja text-xs" aria-label="Diff target branch">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="main">main</SelectItem>
                  {branches
                    .filter((b) => b.branch_id !== diffSource?.branch_id)
                    .map((b) => (
                      <SelectItem key={b.branch_id} value={b.branch_id}>
                        {b.branch_id}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
            </div>
            <div className="max-h-64 overflow-y-auto rounded-lg border border-[#e7e7e7]">
              {diffLoading ? (
                <div className="p-4 text-center text-xs text-[#595959]">Computing diff...</div>
              ) : diffEntries.length === 0 ? (
                <div className="p-4 text-center text-xs text-[#595959]">{t('branches.no_diffs')}</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Key (hex)</TableHead>
                      <TableHead>Change</TableHead>
                      <TableHead>Sizes</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {diffEntries.map((entry) => (
                      <TableRow key={entry.key_hex}>
                        <TableCell className="font-mono-gamja text-xs">{entry.key_hex}</TableCell>
                        <TableCell className="font-mono-gamja text-xs uppercase">{entry.kind}</TableCell>
                        <TableCell className="font-mono-gamja text-xs tabular-nums">
                          {entry.source_size ?? '-'} / {entry.target_size ?? '-'}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          </div>
          <DialogFooter>
            <Button variant="primary" onClick={() => setDiffSource(null)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(mergeSource)} onOpenChange={(o) => !o && setMergeSource(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('branches.merge')}: {mergeSource?.branch_id}</DialogTitle>
            <DialogDescription>Atomically merge overlay deltas into target branch.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleMerge} className="space-y-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">{t('branches.target')}</label>
              <Select value={mergeTarget} onValueChange={setMergeTarget}>
                <SelectTrigger aria-label="Merge target branch">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="main">main</SelectItem>
                  {branches
                    .filter((b) => b.status === 'active' && b.branch_id !== mergeSource?.branch_id)
                    .map((b) => (
                      <SelectItem key={b.branch_id} value={b.branch_id}>
                        {b.branch_id}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">{t('branches.strategy')}</label>
              <Select value={mergeStrategy} onValueChange={(v) => setMergeStrategy(v as MergeStrategy)}>
                <SelectTrigger aria-label="Merge strategy">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="fail_on_conflict">fail_on_conflict</SelectItem>
                  <SelectItem value="fast_forward">fast_forward</SelectItem>
                  <SelectItem value="source_wins">source_wins</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <DialogFooter>
              <Button type="button" variant="secondary" onClick={() => setMergeSource(null)}>
                {t('op.cancel')}
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {t('branches.merge')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog open={Boolean(deleteTarget)} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('branches.delete')}</AlertDialogTitle>
            <AlertDialogDescription>
              Delete branch {deleteTarget?.branch_id} and release its COW overlay pins?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDelete()}>
              {t('branches.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
