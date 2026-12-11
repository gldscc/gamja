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

export function useBucketUploads({
  csrfToken,
  selectedBucket,
  prefix,
  catalogPage,
  onReloadObjects,
  canDispatch,
}: UseBucketUploadsParams) {
  const { toast } = useToast();
  const [uploadProgress, setUploadProgress] = React.useState<number | null>(null);
  const [uploadStatusText, setUploadStatusText] = React.useState('');
  const uploadAbortRef = React.useRef<AbortController | null>(null);

  async function performUpload(file: File, resumeSession?: UploadSession) {
    if (!canDispatch() || !selectedBucket || !catalogPage) return;
    const maxBytes = catalogPage.max_upload_bytes ?? 0;
    if (maxBytes > 0 && file.size > maxBytes) {
      toast(t('user.upload_too_large', { name: file.name, max: byteText(maxBytes) }), 'error');
      return;
    }

    const targetKey = resumeSession?.path ?? `${prefix}${file.name}`;
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    setUploadProgress(0);
    setUploadStatusText(t('user.upload_preparing', { name: file.name }));

    try {
      const useResumable =
        Boolean(resumeSession) || (catalogPage.resumable && file.size > 8 * 1024 * 1024);
      if (useResumable) {
        await resumableUpload(
          { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: targetKey },
          file,
          {
            session: resumeSession,
            signal: controller.signal,
            onProgress: (ratio, text) => {
              setUploadProgress(Math.round(ratio * 100));
              setUploadStatusText(text);
            },
          },
        );
      } else {
        await uploadFile(selectedBucket, targetKey, file, csrfToken, {
          kind: 'objects',
          signal: controller.signal,
          onProgress: (ratio) => {
            setUploadProgress(Math.round(ratio * 100));
            setUploadStatusText(t('user.upload_uploading', { name: file.name }));
          },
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
      uploadAbortRef.current = null;
      setUploadProgress(null);
      setUploadStatusText('');
    }
  }

  async function handleDiscardUpload(session: UploadSession) {
    if (!canDispatch() || !selectedBucket || !catalogPage) return;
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
    }
  }

  function cancelUpload() {
    uploadAbortRef.current?.abort();
  }

  return {
    uploadProgress,
    uploadStatusText,
    performUpload,
    handleDiscardUpload,
    cancelUpload,
  };
}
