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
import { ApiError, mkdir, renameUserFile, storageCommand } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { FileEntry, Locale } from '@/lib/types';

export interface FileActionDialogsProps {
  selectedShareId: string;
  dirPath: string;
  csrfToken: string;
  locale: Locale;
  mkdirOpen: boolean;
  onMkdirOpenChange: (open: boolean) => void;
  renameTarget: FileEntry | null;
  onRenameTargetChange: (entry: FileEntry | null) => void;
  deleteEntryTarget: FileEntry | null;
  onDeleteEntryTargetChange: (entry: FileEntry | null) => void;
  onReloadDirectory: () => Promise<void>;
}

export function FileActionDialogs({
  selectedShareId,
  dirPath,
  csrfToken,
  locale,
  mkdirOpen,
  onMkdirOpenChange,
  renameTarget,
  onRenameTargetChange,
  deleteEntryTarget,
  onDeleteEntryTargetChange,
  onReloadDirectory,
}: FileActionDialogsProps) {
  const { toast } = useToast();
  const [folderName, setFolderName] = React.useState('');
  const [renameValue, setRenameValue] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    setRenameValue(renameTarget?.name ?? '');
  }, [renameTarget]);

  async function handleCreateFolder(event: React.FormEvent) {
    event.preventDefault();
    if (!folderName.trim() || busy) return;
    const clean = folderName.trim().replace(/^\/+|\/+$/g, '');
    if (!clean || clean.includes('/')) {
      toast('Enter a single folder name.', 'error');
      return;
    }
    const targetPath = dirPath ? `${dirPath}/${clean}` : clean;
    setBusy(true);
    try {
      await mkdir(selectedShareId, targetPath, csrfToken, 'files');
      onMkdirOpenChange(false);
      setFolderName('');
      toast('Folder created.', 'success');
      await onReloadDirectory();
    } catch {
      toast('Failed to create folder.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleRenameEntry(event: React.FormEvent) {
    event.preventDefault();
    if (!renameTarget || !renameValue.trim() || busy) return;
    const oldPath = dirPath ? `${dirPath}/${renameTarget.name}` : renameTarget.name;
    const rawTarget = renameValue.trim().replace(/^\/+/, '');
    const newPath = rawTarget.includes('/')
      ? rawTarget
      : dirPath
        ? `${dirPath}/${rawTarget}`
        : rawTarget;
    if (newPath === oldPath) {
      onRenameTargetChange(null);
      return;
    }
    setBusy(true);
    try {
      await renameUserFile(
        {
          share: selectedShareId,
          path: oldPath,
          target: newPath,
          version: renameTarget.version,
        },
        csrfToken,
      );
      toast(`Renamed ${renameTarget.name} to ${rawTarget}.`, 'success');
      onRenameTargetChange(null);
      await onReloadDirectory();
    } catch (err) {
      toast(err instanceof ApiError ? `Rename failed (${err.status}).` : 'Rename failed.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteEntry() {
    if (!deleteEntryTarget || busy) return;
    const entryPath = dirPath ? `${dirPath}/${deleteEntryTarget.name}` : deleteEntryTarget.name;
    setBusy(true);
    try {
      await storageCommand(
        {
          operation: 'delete',
          share: selectedShareId,
          path: entryPath,
          version: deleteEntryTarget.version,
        },
        csrfToken,
        'files',
      );
      toast(`Deleted ${deleteEntryTarget.name}.`, 'success');
      onDeleteEntryTargetChange(null);
      await onReloadDirectory();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        toast('Directory is not empty or item changed.', 'error');
      } else {
        toast('Failed to delete entry.', 'error');
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Dialog
        open={Boolean(renameTarget)}
        onOpenChange={(open) => {
          if (!open) onRenameTargetChange(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.rename', undefined, locale)}</DialogTitle>
            <DialogDescription>
              Enter a new name or relative path for {renameTarget?.name}.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleRenameEntry} className="space-y-3">
            <Input
              value={renameValue}
              onChange={(e) => setRenameValue(e.target.value)}
              className="font-mono-gamja text-xs"
              required
              autoComplete="off"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => onRenameTargetChange(null)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy || !renameValue.trim()}>
                {t('user.rename', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={mkdirOpen} onOpenChange={onMkdirOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_folder', undefined, locale)}</DialogTitle>
            <DialogDescription>Create a folder in {dirPath || '/'}.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateFolder} className="space-y-3">
            <Input
              value={folderName}
              onChange={(e) => setFolderName(e.target.value)}
              placeholder="folder-name"
              required
              autoComplete="off"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => onMkdirOpenChange(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy || !folderName.trim()}>
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteEntryTarget)}
        onOpenChange={(open) => {
          if (!open) onDeleteEntryTargetChange(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete item</AlertDialogTitle>
            <AlertDialogDescription>
              Permanently delete {deleteEntryTarget?.name}?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteEntry()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
