import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { uploadCommand, uploadFile } from '@/lib/api';
import { byteText } from '@/lib/format';
import type { UploadSession, UserCatalogResponse } from '@/lib/types';
import { resumableUpload, SourceMismatchError } from '@/lib/upload';

export interface UseBucketUploadsParams {
  csrfToken: string;
  selectedBucket: string | null;
  prefix: string;
  catalogPage: UserCatalogResponse | null;
  onReloadObjects: (bucket: string, targetPrefix: string) => Promise<void>;
}

export function useBucketUploads({
  csrfToken,
  selectedBucket,
  prefix,
  catalogPage,
  onReloadObjects,
}: UseBucketUploadsParams) {
  const { toast } = useToast();
  const [uploadProgress, setUploadProgress] = React.useState<number | null>(null);
  const [uploadStatusText, setUploadStatusText] = React.useState('');
  const uploadAbortRef = React.useRef<AbortController | null>(null);

  async function performUpload(file: File, resumeSession?: UploadSession) {
    if (!selectedBucket) return;
    const maxBytes = catalogPage?.max_upload_bytes ?? 0;
    if (maxBytes > 0 && file.size > maxBytes) {
      toast(`${file.name} exceeds max upload size (${byteText(maxBytes)}).`, 'error');
      return;
    }

    const targetKey = resumeSession?.path ?? `${prefix}${file.name}`;
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    setUploadProgress(0);
    setUploadStatusText(`Preparing ${file.name}`);

    try {
      const useResumable =
        Boolean(resumeSession) || (catalogPage?.resumable && file.size > 8 * 1024 * 1024);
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
            setUploadStatusText(`Uploading ${file.name}`);
          },
        });
      }
      toast(`${file.name} uploaded.`, 'success');
      await onReloadObjects(selectedBucket, prefix);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        toast('Upload paused or canceled.', 'warning');
      } else if (err instanceof SourceMismatchError) {
        toast(err.message, 'error');
      } else {
        toast(`Upload failed for ${file.name}.`, 'error');
      }
    } finally {
      uploadAbortRef.current = null;
      setUploadProgress(null);
      setUploadStatusText('');
    }
  }

  async function handleDiscardUpload(session: UploadSession) {
    if (!selectedBucket) return;
    try {
      await uploadCommand(
        { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: session.path },
        'abort',
        { id: session.id },
      );
      toast('Discarded unfinished upload.', 'success');
      await onReloadObjects(selectedBucket, prefix);
    } catch {
      toast('Failed to discard upload.', 'error');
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
