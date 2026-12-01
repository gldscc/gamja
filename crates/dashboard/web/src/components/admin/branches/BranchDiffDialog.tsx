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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { t } from '@/lib/i18n';
import type { BranchDiffEntry, BranchRef } from '@/lib/types';

export interface BranchDiffDialogProps {
  source: BranchRef | null;
  target: string;
  branches: BranchRef[];
  entries: BranchDiffEntry[];
  loading: boolean;
  onTargetChange: (target: string) => void;
  onClose: () => void;
}

export function BranchDiffDialog({
  source,
  target,
  branches,
  entries,
  loading,
  onTargetChange,
  onClose,
}: BranchDiffDialogProps) {
  return (
    <Dialog open={Boolean(source)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>
            {t('branches.diff')}: {source?.branch_id} vs {target}
          </DialogTitle>
          <DialogDescription>O(|delta|) key differences against target branch.</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Select value={target} onValueChange={onTargetChange}>
              <SelectTrigger className="w-56 font-mono-gamja text-xs" aria-label="Diff target branch">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="main">main</SelectItem>
                {branches
                  .filter((b) => b.branch_id !== source?.branch_id)
                  .map((b) => (
                    <SelectItem key={b.branch_id} value={b.branch_id}>
                      {b.branch_id}
                    </SelectItem>
                  ))}
              </SelectContent>
            </Select>
          </div>
          <div className="max-h-64 overflow-y-auto rounded-lg border border-[#e7e7e7]">
            {loading ? (
              <div className="p-4 text-center text-xs text-[#595959]">Computing diff...</div>
            ) : entries.length === 0 ? (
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
                  {entries.map((entry) => (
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
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
