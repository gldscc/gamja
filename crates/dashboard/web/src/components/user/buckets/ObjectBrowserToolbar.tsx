import * as React from 'react';
import { FolderPlus, Layers, RefreshCw, Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { t } from '@/lib/i18n';
import type { Locale, UploadSession } from '@/lib/types';

export interface ObjectBrowserToolbarProps {
  selectedBucket: string;
  prefix: string;
  canMkdir: boolean;
  canUpload: boolean;
  loadingObjects: boolean;
  uploadProgress: number | null;
  uploadStatusText: string;
  locale: Locale;
  onBackToBuckets: () => void;
  onNavigatePrefix: (nextPrefix: string) => void;
  onMountBucket: () => void;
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
  uploadProgress,
  uploadStatusText,
  locale,
  onBackToBuckets,
  onNavigatePrefix,
  onMountBucket,
  onOpenMkdir,
  onUploadFile,
  onCancelUpload,
  onRefresh,
}: ObjectBrowserToolbarProps) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const prefixParts = prefix.split('/').filter(Boolean);

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={onBackToBuckets}>
            {t('user.buckets', undefined, locale)}
          </Button>
          <span className="text-[#595959]">/</span>
          <button
            type="button"
            onClick={() => onNavigatePrefix('')}
            className="rounded px-1.5 py-0.5 font-mono-gamja font-semibold text-[#161616] hover:bg-[#f3f3f3]"
          >
            {selectedBucket}
          </button>
          {prefixParts.map((part, idx) => {
            const partPath = `${prefixParts.slice(0, idx + 1).join('/')}/`;
            return (
              <React.Fragment key={partPath}>
                <span className="text-[#595959]">/</span>
                <button
                  type="button"
                  onClick={() => onNavigatePrefix(partPath)}
                  className="rounded px-1.5 py-0.5 font-mono-gamja text-[#161616] hover:bg-[#f3f3f3]"
                >
                  {part}
                </button>
              </React.Fragment>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={onMountBucket}>
            <Layers className="h-3.5 w-3.5" />
            <span>{t('projections.mount_action', undefined, locale)}</span>
          </Button>
          {canMkdir && (
            <Button variant="secondary" size="sm" onClick={onOpenMkdir}>
              <FolderPlus className="h-3.5 w-3.5" />
              <span>{t('user.new_folder', undefined, locale)}</span>
            </Button>
          )}
          {canUpload && (
            <>
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (file) void onUploadFile(file);
                }}
              />
              <Button
                variant="primary"
                size="sm"
                onClick={() => fileInputRef.current?.click()}
                disabled={uploadProgress !== null}
              >
                <Upload className="h-3.5 w-3.5" />
                <span>{t('user.upload', undefined, locale)}</span>
              </Button>
            </>
          )}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void onRefresh()}
            disabled={loadingObjects}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t('nav.refresh', undefined, locale)}</span>
          </Button>
        </div>
      </div>

      {uploadProgress !== null && (
        <Card>
          <CardContent className="space-y-2 p-4">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-medium text-[#161616]">{uploadStatusText}</span>
              <div className="flex items-center gap-2">
                <span className="font-mono-gamja tabular-nums text-[#595959]">
                  {uploadProgress}%
                </span>
                <Button variant="ghost" size="sm" onClick={onCancelUpload}>
                  Cancel
                </Button>
              </div>
            </div>
            <progress
              value={uploadProgress}
              max={100}
              className="h-1.5 w-full overflow-hidden rounded-full bg-[#e7e7e7] [&::-moz-progress-bar]:bg-[#161616] [&::-webkit-progress-bar]:bg-[#e7e7e7] [&::-webkit-progress-value]:bg-[#161616]"
            />
          </CardContent>
        </Card>
      )}
    </>
  );
}
