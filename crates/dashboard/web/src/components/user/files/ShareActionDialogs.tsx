import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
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
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, containerCommand } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { ContainerRecord, Locale } from '@/lib/types';

export interface ShareActionDialogsProps {
  createOpen: boolean;
  onCreateOpenChange: (open: boolean) => void;
  deleteTarget: ContainerRecord | null;
  onDeleteTargetChange: (target: ContainerRecord | null) => void;
  csrfToken: string;
  locale: Locale;
  onRefresh: () => Promise<void>;
}

export function ShareActionDialogs({
  createOpen,
  onCreateOpenChange,
  deleteTarget,
  onDeleteTargetChange,
  csrfToken,
  locale,
  onRefresh,
}: ShareActionDialogsProps) {
  const { toast } = useToast();
  const [newShareName, setNewShareName] = React.useState('');
  const [newShareUid, setNewShareUid] = React.useState('1000');
  const [newShareGid, setNewShareGid] = React.useState('1000');
  const [newShareMode, setNewShareMode] = React.useState('0775');
  const [newShareReadOnly, setNewShareReadOnly] = React.useState(false);

  const createShareAction = useAsyncAction({
    mapError: (err) =>
      err instanceof ApiError && err.status === 409
        ? t('files.share_exists', undefined, locale)
        : t('files.share_invalid', undefined, locale),
  });
  const deleteShareAction = useAsyncAction();
  const shareBusy = createShareAction.loading || deleteShareAction.loading;
  const shareError = createShareAction.error;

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
      onCreateOpenChange(false);
      setNewShareName('');
      toast(t('files.share_created', { name: trimmed }, locale), 'success');
      await onRefresh();
    });
  }

  async function handleDeleteShare() {
    if (!deleteTarget || shareBusy) return;
    const target = deleteTarget;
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
        toast(t('files.share_deleted', { name: target.name }, locale), 'success');
        onDeleteTargetChange(null);
        await onRefresh();
      },
      {
        onError: () => {
          toast(t('files.share_not_empty', undefined, locale), 'error');
        },
      },
    );
  }

  return (
    <>
      <Dialog open={createOpen} onOpenChange={onCreateOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_share', undefined, locale)}</DialogTitle>
            <DialogDescription>{t('files.share_create_desc', undefined, locale)}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateShare} className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium text-ink">{t('user.col_name', undefined, locale)}</label>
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
                <label className="text-xs font-medium text-ink">UID</label>
                <Input
                  type="number"
                  value={newShareUid}
                  onChange={(e) => setNewShareUid(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium text-ink">GID</label>
                <Input
                  type="number"
                  value={newShareGid}
                  onChange={(e) => setNewShareGid(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium text-ink">{t('files.mode', undefined, locale)}</label>
                <Input
                  value={newShareMode}
                  onChange={(e) => setNewShareMode(e.target.value)}
                  className="font-code"
                />
              </div>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-line-soft px-3 py-2">
              <span className="text-xs font-medium text-ink">{t('files.read_only', undefined, locale)}</span>
              <Switch checked={newShareReadOnly} onCheckedChange={setNewShareReadOnly} />
            </div>
            {shareError && (
              <div className="rounded-md border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong">
                {shareError}
              </div>
            )}
            <DialogFooter>
              <Button variant="secondary" onClick={() => onCreateOpenChange(false)}>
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
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) onDeleteTargetChange(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('files.delete_share_title', undefined, locale)}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('files.delete_share_confirm', { name: deleteTarget?.name ?? '' }, locale)}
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
