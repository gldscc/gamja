import type * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { t } from '@/lib/i18n';
import type { BranchRef, MergeStrategy } from '@/lib/types';

export interface BranchMergeDialogProps {
  source: BranchRef | null;
  target: string;
  strategy: MergeStrategy;
  branches: BranchRef[];
  busy: boolean;
  onTargetChange: (target: string) => void;
  onStrategyChange: (strategy: MergeStrategy) => void;
  onSubmit: (event: React.FormEvent) => void;
  onClose: () => void;
}

export function BranchMergeDialog({
  source,
  target,
  strategy,
  branches,
  busy,
  onTargetChange,
  onStrategyChange,
  onSubmit,
  onClose,
}: BranchMergeDialogProps) {
  return (
    <Dialog open={Boolean(source)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {t('branches.merge')}: {source?.branch_id}
          </DialogTitle>
          <DialogDescription>Atomically merge overlay deltas into target branch.</DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="space-y-3">
          <FormField label={t('branches.target')} className="space-y-1">
            <Select value={target} onValueChange={onTargetChange}>
              <SelectTrigger aria-label="Merge target branch">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="main">main</SelectItem>
                {branches
                  .filter((b) => b.status === 'active' && b.branch_id !== source?.branch_id)
                  .map((b) => (
                    <SelectItem key={b.branch_id} value={b.branch_id}>
                      {b.branch_id}
                    </SelectItem>
                  ))}
              </SelectContent>
            </Select>
          </FormField>

          <FormField label={t('branches.strategy')} className="space-y-1">
            <Select value={strategy} onValueChange={(v) => onStrategyChange(v as MergeStrategy)}>
              <SelectTrigger aria-label="Merge strategy">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="fail_on_conflict">fail_on_conflict</SelectItem>
                <SelectItem value="fast_forward">fast_forward</SelectItem>
                <SelectItem value="source_wins">source_wins</SelectItem>
              </SelectContent>
            </Select>
          </FormField>

          <DialogFooter>
            <Button type="button" variant="secondary" onClick={onClose}>
              {t('op.cancel')}
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {t('branches.merge')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
