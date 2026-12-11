import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { uploadCommand, uploadFile } from '@/lib/api';
import { byteText } from '@/lib/format';
import type { UploadSession, UserCatalogResponse } from '@/lib/types';
import { resumableUpload, SourceMismatchError } from '@/lib/upload';
import { t } from '@/lib/i18n';

export interface UseBucketUploadsParams {
  csrfToken: string;
  selectedBucket: string | null;
  prefix: string;
  catalogPage: UserCatalogResponse | null;
  onReloadObjects: () => Promise<void>;
  canDispatch: () => boolean;
}

interface Transfer {
  kind: 'transfer';
  controller: AbortController;
}

type UploadOperation = Transfer | { kind: 'discard' };

interface UploadDisplay {
  progress: number | null;
  statusText: string;
}

export function useBucketUploads({
  csrfToken,
  selectedBucket,
  prefix,
  catalogPage,
  onReloadObjects,
  canDispatch,
}: UseBucketUploadsParams) {
  const { toast } = useToast();
  // The ref owns admission and cancellation synchronously, before React renders.
  // State is its render projection (including the owning transfer's progress).
  const activeRef = React.useRef<UploadOperation | null>(null);
  const [display, setDisplay] = React.useState<UploadDisplay | null>(null);

  function begin(operation: UploadOperation, statusText = '') {
    if (activeRef.current !== null) return false;
    activeRef.current = operation;
    setDisplay({ progress: operation.kind === 'transfer' ? 0 : null, statusText });
    return true;
  }

  function finish(operation: UploadOperation) {
    if (activeRef.current !== operation) return;
    activeRef.current = null;
    setDisplay(null);
  }

  function reportProgress(transfer: Transfer, ratio: number, statusText: string) {
    if (activeRef.current !== transfer) return;
    setDisplay({ progress: Math.round(ratio * 100), statusText });
  }

  async function performUpload(file: File, resumeSession?: UploadSession) {
    if (!canDispatch() || !selectedBucket || !catalogPage) return;
    const targetKey = resumeSession?.path ?? `${prefix}${file.name}`;
    const controller = new AbortController();
    const transfer: Transfer = { kind: 'transfer', controller };
    if (!begin(transfer, t('user.upload_preparing', { name: file.name }))) return;

    try {
      const maxBytes = catalogPage.max_upload_bytes ?? 0;
      if (maxBytes > 0 && file.size > maxBytes) {
        toast(t('user.upload_too_large', { name: file.name, max: byteText(maxBytes) }), 'error');
        return;
      }
      const useResumable =
        Boolean(resumeSession) || (catalogPage.resumable && file.size > 8 * 1024 * 1024);
      if (useResumable) {
        await resumableUpload(
          { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: targetKey },
          file,
          {
            session: resumeSession,
            signal: controller.signal,
            onProgress: (ratio, text) => reportProgress(transfer, ratio, text),
          },
        );
      } else {
        await uploadFile(selectedBucket, targetKey, file, csrfToken, {
          kind: 'objects',
          signal: controller.signal,
          onProgress: (ratio) =>
            reportProgress(transfer, ratio, t('user.upload_uploading', { name: file.name })),
        });
      }
      toast(t('user.upload_done', { name: file.name }), 'success');
      await onReloadObjects();
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        toast(t('user.upload_aborted'), 'warning');
      } else if (err instanceof SourceMismatchError) {
        toast(err.message, 'error');
      } else {
        toast(t('user.upload_failed', { name: file.name }), 'error');
      }
    } finally {
      finish(transfer);
    }
  }

  async function handleDiscardUpload(session: UploadSession) {
    if (!canDispatch() || !selectedBucket || !catalogPage) return;
    // A discard and a resume of the same pending session must never overlap.
    const discard: UploadOperation = { kind: 'discard' };
    if (!begin(discard)) return;
    try {
      await uploadCommand(
        { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: session.path },
        'abort',
        { id: session.id },
      );
      toast(t('user.upload_discarded'), 'success');
      await onReloadObjects();
    } catch {
      toast(t('user.upload_discard_failed'), 'error');
    } finally {
      finish(discard);
    }
  }

  function cancelUpload() {
    const operation = activeRef.current;
    if (operation?.kind === 'transfer') operation.controller.abort();
  }

  return {
    uploadBusy: display !== null,
    uploadProgress: display?.progress ?? null,
    uploadStatusText: display?.statusText ?? '',
    performUpload,
    handleDiscardUpload,
    cancelUpload,
  };
}
