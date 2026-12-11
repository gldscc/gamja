import { useStorageUpload } from '@/hooks/useStorageUpload';
import type { UploadSession, UserCatalogResponse } from '@/lib/types';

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
  const { performUpload, discardUpload, ...display } = useStorageUpload({
    canDispatch,
    onReload: onReloadObjects,
  });

  return {
    ...display,
    async performUpload(file: File, resumeSession?: UploadSession) {
      if (!selectedBucket || !catalogPage) return;
      await performUpload(file, {
        target: {
          csrf: csrfToken,
          kind: 'objects',
          share: selectedBucket,
          path: resumeSession?.path ?? `${prefix}${file.name}`,
        },
        maxBytes: catalogPage.max_upload_bytes,
        resumable: catalogPage.resumable,
        resumeSession,
      });
    },
    async handleDiscardUpload(session: UploadSession) {
      if (!selectedBucket || !catalogPage) return;
      await discardUpload(
        { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: session.path },
        session.id,
      );
    },
  };
}
