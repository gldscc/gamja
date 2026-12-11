import * as React from 'react';
import { BrowserToolbar } from '@/components/shared/BrowserToolbar';
import type { Locale, UploadSession } from '@/lib/types';

export interface ObjectBrowserToolbarProps {
  selectedBucket: string;
  prefix: string;
  canMkdir: boolean;
  canUpload: boolean;
  loadingObjects: boolean;
  uploadBusy: boolean;
  uploadProgress: number | null;
  uploadStatusText: string;
  locale: Locale;
  onNavigatePrefix: (nextPrefix: string) => void;
  onOpenMkdir: () => void;
  onUploadFile: (file: File, resumeSession?: UploadSession) => Promise<void>;
  onCancelUpload: () => void;
  onRefresh: () => Promise<void>;
}

export function ObjectBrowserToolbar({
  selectedBucket,
  prefix,
  canMkdir,
  canUpload,
  loadingObjects,
  uploadBusy,
  uploadProgress,
  uploadStatusText,
  locale,
  onNavigatePrefix,
  onOpenMkdir,
  onUploadFile,
  onCancelUpload,
  onRefresh,
}: ObjectBrowserToolbarProps) {
  const prefixParts = prefix.split('/').filter(Boolean);

  return (
    <BrowserToolbar
      canMkdir={canMkdir}
      canUpload={canUpload}
      loading={loadingObjects}
      uploadBusy={uploadBusy}
      uploadProgress={uploadProgress}
      uploadStatusText={uploadStatusText}
      locale={locale}
      onOpenMkdir={onOpenMkdir}
      onUploadFile={onUploadFile}
      onCancelUpload={onCancelUpload}
      onRefresh={onRefresh}
    >
      <button
        type="button"
        onClick={() => onNavigatePrefix('')}
        className="rounded px-1.5 py-0.5 font-code font-semibold text-ink hover:bg-soft"
      >
        {selectedBucket}
      </button>
      {prefixParts.map((part, idx) => {
        const partPath = `${prefixParts.slice(0, idx + 1).join('/')}/`;
        return (
          <React.Fragment key={partPath}>
            <span className="text-muted">/</span>
            <button
              type="button"
              onClick={() => onNavigatePrefix(partPath)}
              className="rounded px-1.5 py-0.5 font-code text-ink hover:bg-soft"
            >
              {part}
            </button>
          </React.Fragment>
        );
      })}
    </BrowserToolbar>
  );
}
