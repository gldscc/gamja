import * as React from 'react';
import { Clock, GitBranch, Plus, X } from 'lucide-react';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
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
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { ApiError, createUserBranch, listUserBranches } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { BranchRef, BranchScope, Locale } from '@/lib/types';

export interface BranchTimeTravelBarProps {
  csrfToken: string;
  locale: Locale;
  scope: BranchScope;
  selectedBranch: string;
  onSelectBranch: (branch: string) => void;
  asOfInput: string;
  onAsOfInputChange: (val: string) => void;
}

export function parseAsOfMs(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  if (Number.isFinite(num) && num > 0) return Math.floor(num);
  return null;
}

export function BranchTimeTravelBar({
  csrfToken,
  locale,
  scope,
  selectedBranch,
  onSelectBranch,
  asOfInput,
  onAsOfInputChange,
}: BranchTimeTravelBarProps) {
  const { toast } = useToast();
  const [branches, setBranches] = React.useState<BranchRef[]>([]);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [newBranchId, setNewBranchId] = React.useState('');
  const [parentBranch, setParentBranch] = React.useState('main');
  const [createAsOf, setCreateAsOf] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const branchesReq = useLatestRequest();

  const loadBranches = React.useCallback(async () => {
    await branchesReq.run(
      () => listUserBranches(scope),
      (list) => setBranches(list.filter((b) => b.status === 'active')),
      () => setBranches([]),
    );
  }, [branchesReq, scope.kind, scope.target]);

  React.useEffect(() => {
    void loadBranches();
  }, [loadBranches]);

  async function handleCreateBranch(event: React.FormEvent) {
    event.preventDefault();
    const id = newBranchId.trim();
    if (!id || busy) return;
    setBusy(true);
    try {
      const asOfMs = parseAsOfMs(createAsOf);
      const created = await createUserBranch(
        {
          branch_id: id,
          ...(parentBranch && parentBranch !== 'main' ? { parent_branch: parentBranch } : {}),
          scope,
          ...(asOfMs ? { as_of: { kind: 'timestamp_ms', value: asOfMs } } : {}),
        },
        csrfToken,
      );
      toast(`Branch ${created.branch_id} created.`, 'success');
      setCreateOpen(false);
      setNewBranchId('');
      setCreateAsOf('');
      await loadBranches();
      onSelectBranch(created.branch_id);
    } catch (err) {
      toast(
        err instanceof ApiError ? `Branch creation failed (${err.status}).` : 'Branch creation failed.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  const branchOptions = React.useMemo(() => {
    const names = new Set<string>(['main']);
    for (const b of branches) {
      names.add(b.branch_id);
    }
    if (selectedBranch) names.add(selectedBranch);
    return Array.from(names);
  }, [branches, selectedBranch]);

  return (
    <>
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-[#e7e7e7] bg-[#fafafa] px-3 py-2">
        <div className="flex items-center gap-1.5 text-xs font-medium text-[#595959]">
          <GitBranch className="h-3.5 w-3.5" />
          <span>{t('branches.branch', undefined, locale)}</span>
        </div>
        <Select value={selectedBranch || 'main'} onValueChange={onSelectBranch}>
          <SelectTrigger
            size="sm"
            className="w-[170px] bg-white font-mono-gamja text-xs"
            aria-label="Select branch"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {branchOptions.map((name) => (
              <SelectItem key={name} value={name}>
                {name === 'main' ? t('branches.main', undefined, locale) : name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <div className="flex items-center gap-1.5">
          <Clock className="h-3.5 w-3.5 text-[#595959]" />
          <Input
            value={asOfInput}
            onChange={(e) => onAsOfInputChange(e.target.value)}
            placeholder={t('branches.as_of_placeholder', undefined, locale)}
            aria-label="As-Of timestamp ms"
            className="h-8 w-40 bg-white font-mono-gamja text-xs tabular-nums"
          />
          {asOfInput.trim() && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => onAsOfInputChange('')}
              aria-label="Clear As-Of"
            >
              <X className="h-3.5 w-3.5" />
            </Button>
          )}
        </div>

        <Button type="button" variant="secondary" size="sm" onClick={() => setCreateOpen(true)}>
          <Plus className="h-3.5 w-3.5" />
          <span>{t('branches.new', undefined, locale)}</span>
        </Button>
      </div>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('branches.create_title', undefined, locale)}</DialogTitle>
            <DialogDescription>
              {scope.kind}: {scope.target}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateBranch} className="space-y-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">
                {t('branches.branch_id', undefined, locale)}
              </label>
              <Input
                required
                value={newBranchId}
                onChange={(e) => setNewBranchId(e.target.value)}
                placeholder="exp/feature-1"
                className="font-mono-gamja text-xs"
              />
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">
                {t('branches.parent', undefined, locale)}
              </label>
              <Select value={parentBranch} onValueChange={setParentBranch}>
                <SelectTrigger aria-label="Parent branch" className="font-mono-gamja text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {branchOptions.map((name) => (
                    <SelectItem key={name} value={name}>
                      {name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">
                {t('branches.as_of', undefined, locale)}
              </label>
              <Input
                value={createAsOf}
                onChange={(e) => setCreateAsOf(e.target.value)}
                placeholder={t('branches.as_of_placeholder', undefined, locale)}
                className="font-mono-gamja text-xs tabular-nums"
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="secondary" onClick={() => setCreateOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy || !newBranchId.trim()}>
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
