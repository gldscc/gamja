import * as React from 'react';
import { ChevronRight, FolderOpen, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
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
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, containerCommand } from '@/lib/api';
import { formatUsageBytes } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ContainerRecord, Locale, ShareInfo, UserUsageResponse } from '@/lib/types';

export interface ShareListPanelProps {
  shares: ShareInfo[];
  containers: ContainerRecord[];
  canCreateShare: boolean;
  usage: UserUsageResponse | null;
  loadingShares: boolean;
  csrfToken: string;
  locale: Locale;
  onSelectShareId: (shareId: string) => void;
  onRefresh: () => Promise<void>;
}

export function ShareListPanel({
  shares,
  containers,
  canCreateShare,
  usage,
  loadingShares,
  csrfToken,
  locale,
  onSelectShareId,
  onRefresh,
}: ShareListPanelProps) {
  const { toast } = useToast();
  const [shareFilter, setShareFilter] = React.useState('');
  const [sharePage, setSharePage] = React.useState(1);
  const [sharePageSize, setSharePageSize] = React.useState(10);

  const [createShareOpen, setCreateShareOpen] = React.useState(false);
  const [newShareName, setNewShareName] = React.useState('');
  const [newShareUid, setNewShareUid] = React.useState('1000');
  const [newShareGid, setNewShareGid] = React.useState('1000');
  const [newShareMode, setNewShareMode] = React.useState('0775');
  const [newShareReadOnly, setNewShareReadOnly] = React.useState(false);
  const createShareAction = useAsyncAction({
    mapError: (err) =>
      err instanceof ApiError && err.status === 409
        ? 'Share already exists.'
        : 'Check share name and POSIX parameters.',
  });
  const deleteShareAction = useAsyncAction();
  const shareBusy = createShareAction.loading || deleteShareAction.loading;
  const shareError = createShareAction.error;
  const [deleteShareTarget, setDeleteShareTarget] = React.useState<ContainerRecord | null>(null);

  async function handleCreateShare(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = newShareName.trim();
    if (!trimmed || shareBusy) return;
    await createShareAction.run(async () => {
      await containerCommand(
        {
          operation: 'create',
          kind: 'share',
          name: trimmed,
          uid: Number(newShareUid) || 1000,
          gid: Number(newShareGid) || 1000,
          mode: parseInt(newShareMode, 8) || 0o775,
          read_only: newShareReadOnly,
        },
        csrfToken,
      );
      setCreateShareOpen(false);
      setNewShareName('');
      toast(`File share ${trimmed} created.`, 'success');
      await onRefresh();
    });
  }

  async function handleDeleteShare() {
    if (!deleteShareTarget || shareBusy) return;
    const target = deleteShareTarget;
    await deleteShareAction.run(
      async () => {
        await containerCommand(
          {
            operation: 'delete',
            kind: 'share',
            name: target.name,
            revision: target.revision,
          },
          csrfToken,
        );
        toast(`Deleted share ${target.name}.`, 'success');
        setDeleteShareTarget(null);
        await onRefresh();
      },
      {
        onError: () => {
          toast('Share must be empty before deleting.', 'error');
        },
      },
    );
  }

  const filtered = shares.filter((s) =>
    `${s.name ?? ''} ${s.host ?? ''}`.toLowerCase().includes(shareFilter.trim().toLowerCase()),
  );
  const paged = paginateSlice(filtered, sharePage, sharePageSize);

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.shares', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#595959]" />
              <Input
                value={shareFilter}
                onChange={(e) => {
                  setShareFilter(e.target.value);
                  setSharePage(1);
                }}
                placeholder={t('filter.search', undefined, locale)}
                aria-label="Filter file shares"
                className="pl-8 text-xs"
              />
            </div>
            {canCreateShare && (
              <Button variant="primary" size="sm" onClick={() => setCreateShareOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>{t('user.new_share', undefined, locale)}</span>
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void onRefresh()}
              disabled={loadingShares}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t('nav.refresh', undefined, locale)}</span>
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Share</TableHead>
              <TableHead>NFSv4 Endpoint</TableHead>
              <TableHead>Mode</TableHead>
              <TableHead>Usage</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-8 text-center text-xs text-[#595959]">
                  {loadingShares ? 'Loading shares...' : 'No file shares available.'}
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((share) => {
                const rec = containers.find(
                  (c) => c.kind === 'share' && (c.id === share.id || c.name === share.name),
                );
                const sp = usage?.spaces.find(
                  (u) => u.kind === 'share' && (u.id === share.id || u.name === share.name),
                );
                return (
                  <TableRow key={share.id}>
                    <TableCell>
                      <button
                        type="button"
                        onClick={() => onSelectShareId(share.id)}
                        className="inline-flex items-center gap-2 text-xs font-medium text-[#161616] hover:underline"
                      >
                        <FolderOpen className="h-3.5 w-3.5 text-[#595959]" />
                        <span>{share.name}</span>
                        <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                      </button>
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs text-[#595959]">
                      {share.host}:{share.port}
                    </TableCell>
                    <TableCell>
                      <span className="inline-flex rounded-full border border-[#e7e7e7] bg-[#fafafa] px-2 py-0.5 text-[11px] font-medium text-[#161616]">
                        {share.read_only ? 'Read-only' : 'Read/Write'}
                      </span>
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                    </TableCell>
                    <TableCell className="text-right">
                      {rec?.can_delete && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                          onClick={() => setDeleteShareTarget(rec)}
                          aria-label={`Delete share ${share.name}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={sharePageSize}
          onPageChange={setSharePage}
          onPageSizeChange={setSharePageSize}
          ariaLabel="File shares pagination"
        />
      </Card>

      <Dialog open={createShareOpen} onOpenChange={setCreateShareOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_share', undefined, locale)}</DialogTitle>
            <DialogDescription>Configure NFSv4 / WebDAV share settings.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateShare} className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium text-[#161616]">Name</label>
              <Input
                value={newShareName}
                onChange={(e) => setNewShareName(e.target.value)}
                placeholder="team-files"
                minLength={3}
                maxLength={63}
                required
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div className="space-y-1">
                <label className="text-xs font-medium text-[#161616]">UID</label>
                <Input
                  type="number"
                  value={newShareUid}
                  onChange={(e) => setNewShareUid(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium text-[#161616]">GID</label>
                <Input
                  type="number"
                  value={newShareGid}
                  onChange={(e) => setNewShareGid(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium text-[#161616]">Mode</label>
                <Input
                  value={newShareMode}
                  onChange={(e) => setNewShareMode(e.target.value)}
                  className="font-mono-gamja"
                />
              </div>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-[#efefef] px-3 py-2">
              <span className="text-xs font-medium text-[#161616]">Read-only</span>
              <Switch checked={newShareReadOnly} onCheckedChange={setNewShareReadOnly} />
            </div>
            {shareError && (
              <div className="rounded-md border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
                {shareError}
              </div>
            )}
            <DialogFooter>
              <Button variant="secondary" onClick={() => setCreateShareOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={shareBusy || !newShareName.trim()}>
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteShareTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteShareTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete file share</AlertDialogTitle>
            <AlertDialogDescription>
              Delete empty share {deleteShareTarget?.name}?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteShare()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
