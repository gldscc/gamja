import * as React from 'react';
import { Copy } from 'lucide-react';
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
import { ApiError, copyUserObject, mkdir, presignUserObject, storageCommand } from '@/lib/api';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { t } from '@/lib/i18n';
import type { BucketObject, Locale, PresignObjectResponse } from '@/lib/types';

export interface ObjectActionDialogsProps {
  selectedBucket: string;
  prefix: string;
  buckets: string[];
  csrfToken: string;
  locale: Locale;
  mkdirOpen: boolean;
  onMkdirOpenChange: (open: boolean) => void;
  deleteObjTarget: BucketObject | null;
  onDeleteObjTargetChange: (obj: BucketObject | null) => void;
  copyTarget: BucketObject | null;
  onCopyTargetChange: (obj: BucketObject | null) => void;
  presignTarget: BucketObject | null;
  onPresignTargetChange: (obj: BucketObject | null) => void;
  onReloadObjects: () => Promise<void>;
}

export function ObjectActionDialogs({
  selectedBucket,
  prefix,
  buckets,
  csrfToken,
  locale,
  mkdirOpen,
  onMkdirOpenChange,
  deleteObjTarget,
  onDeleteObjTargetChange,
  copyTarget,
  onCopyTargetChange,
  presignTarget,
  onPresignTargetChange,
  onReloadObjects,
}: ObjectActionDialogsProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [folderName, setFolderName] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  const [copyDestBucket, setCopyDestBucket] = React.useState(selectedBucket);
  const [copyDestKey, setCopyDestKey] = React.useState('');

  const [presignMethod, setPresignMethod] = React.useState<'GET' | 'PUT'>('GET');
  const [presignTtlSecs, setPresignTtlSecs] = React.useState('3600');
  const [presignResult, setPresignResult] = React.useState<PresignObjectResponse | null>(null);
  const [presignBusy, setPresignBusy] = React.useState(false);

  React.useEffect(() => {
    if (copyTarget) {
      setCopyDestBucket(selectedBucket);
      setCopyDestKey(`${copyTarget.key}.copy`);
    }
  }, [copyTarget, selectedBucket]);

  React.useEffect(() => {
    if (presignTarget) {
      setPresignMethod('GET');
      setPresignTtlSecs('3600');
      setPresignResult(null);
    }
  }, [presignTarget]);

  async function handleCreateFolder(event: React.FormEvent) {
    event.preventDefault();
    if (!folderName.trim() || busy) return;
    const clean = folderName.trim().replace(/^\/+|\/+$/g, '');
    if (!clean || clean.includes('/')) {
      toast('Enter a single folder name without slashes.', 'error');
      return;
    }
    setBusy(true);
    try {
      await mkdir(selectedBucket, `${prefix}${clean}`, csrfToken, 'objects');
      onMkdirOpenChange(false);
      setFolderName('');
      toast('Folder created.', 'success');
      await onReloadObjects();
    } catch {
      toast('Failed to create folder.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteObject() {
    if (!deleteObjTarget || busy) return;
    setBusy(true);
    try {
      await storageCommand(
        {
          operation: 'delete',
          share: selectedBucket,
          path: deleteObjTarget.key,
          version: deleteObjTarget.version,
        },
        csrfToken,
        'objects',
      );
      toast(`Deleted ${deleteObjTarget.key}.`, 'success');
      onDeleteObjTargetChange(null);
      await onReloadObjects();
    } catch {
      toast('Failed to delete object.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleCopyObject(event: React.FormEvent) {
    event.preventDefault();
    if (!copyTarget || !copyDestBucket || !copyDestKey.trim() || busy) return;
    setBusy(true);
    try {
      await copyUserObject(
        {
          source_bucket: selectedBucket,
          source_key: copyTarget.key,
          dest_bucket: copyDestBucket,
          dest_key: copyDestKey.trim(),
          version: copyTarget.version,
        },
        csrfToken,
      );
      toast(`Copied to ${copyDestBucket}/${copyDestKey.trim()}.`, 'success');
      onCopyTargetChange(null);
      await onReloadObjects();
    } catch (err) {
      toast(err instanceof ApiError ? `Copy failed (${err.status}).` : 'Copy failed.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handlePresignObject(event: React.FormEvent) {
    event.preventDefault();
    if (!presignTarget || presignBusy) return;
    setPresignBusy(true);
    try {
      const ttl = Math.min(604800, Math.max(60, Number(presignTtlSecs) || 3600));
      const res = await presignUserObject(
        {
          bucket: selectedBucket,
          key: presignTarget.key,
          method: presignMethod,
          expires_secs: ttl,
        },
        csrfToken,
      );
      setPresignResult(res);
      toast('Presigned URL generated.', 'success');
    } catch (err) {
      toast(
        err instanceof ApiError
          ? `Presign unavailable (${err.status}).`
          : 'Failed to generate presigned URL.',
        'error',
      );
    } finally {
      setPresignBusy(false);
    }
  }

  return (
    <>
      <Dialog open={mkdirOpen} onOpenChange={onMkdirOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_folder', undefined, locale)}</DialogTitle>
            <DialogDescription>Create a folder under {prefix || '/'}.</DialogDescription>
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
        open={Boolean(deleteObjTarget)}
        onOpenChange={(open) => {
          if (!open) onDeleteObjTargetChange(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete object</AlertDialogTitle>
            <AlertDialogDescription>
              Permanently delete {deleteObjTarget?.key}?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteObject()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog
        open={Boolean(copyTarget)}
        onOpenChange={(open) => {
          if (!open) onCopyTargetChange(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.copy', undefined, locale)}</DialogTitle>
            <DialogDescription>Copy {copyTarget?.key} to another key or bucket.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCopyObject} className="space-y-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">Destination Bucket</label>
              <Select value={copyDestBucket} onValueChange={setCopyDestBucket}>
                <SelectTrigger aria-label="Destination bucket">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {buckets.map((b) => (
                    <SelectItem key={b} value={b}>
                      {b}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">Destination Key</label>
              <Input
                value={copyDestKey}
                onChange={(e) => setCopyDestKey(e.target.value)}
                className="font-mono-gamja text-xs"
                required
              />
            </div>
            <DialogFooter>
              <Button variant="secondary" onClick={() => onCopyTargetChange(null)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy || !copyDestKey.trim()}>
                {t('user.copy', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(presignTarget)}
        onOpenChange={(open) => {
          if (!open) {
            onPresignTargetChange(null);
            setPresignResult(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.presign', undefined, locale)}</DialogTitle>
            <DialogDescription>{presignTarget?.key}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handlePresignObject} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">Method</label>
                <Select
                  value={presignMethod}
                  onValueChange={(v) => setPresignMethod(v === 'PUT' ? 'PUT' : 'GET')}
                >
                  <SelectTrigger aria-label="Presign HTTP method">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="GET">GET (Download)</SelectItem>
                    <SelectItem value="PUT">PUT (Upload)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">TTL (seconds)</label>
                <Input
                  type="number"
                  min={60}
                  max={604800}
                  value={presignTtlSecs}
                  onChange={(e) => setPresignTtlSecs(e.target.value)}
                  className="font-mono-gamja tabular-nums"
                />
              </div>
            </div>

            {presignResult && (
              <div className="space-y-2 rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium text-[#595959]">
                    {presignResult.method} URL
                  </span>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      void copy(presignResult.url, {
                        onSuccess: () => toast('Presigned URL copied.', 'success'),
                      })
                    }
                  >
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copy URL</span>
                  </Button>
                </div>
                <pre className="max-h-28 overflow-auto break-all whitespace-pre-wrap font-mono-gamja text-[11px] text-[#161616]">
                  {presignResult.url}
                </pre>
              </div>
            )}

            <DialogFooter>
              <Button variant="secondary" onClick={() => onPresignTargetChange(null)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={presignBusy}>
                {presignBusy ? 'Generating...' : 'Generate URL'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
