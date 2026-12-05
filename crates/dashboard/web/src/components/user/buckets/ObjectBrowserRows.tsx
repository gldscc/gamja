import { ChevronRight, Download, Files, Folder, Link2, Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { TableCell, TableRow } from '@/components/ui/table';
import { byteText, formatUnixUtc } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BucketObject, Locale } from '@/lib/types';

export type ObjectRow =
  | { kind: 'prefix'; name: string; fullPrefix: string }
  | { kind: 'object'; name: string; obj: BucketObject };

export interface ObjectBrowserRowsProps {
  rows: ObjectRow[];
  selectedBucket: string;
  loadingObjects: boolean;
  locale: Locale;
  onNavigatePrefix: (nextPrefix: string) => void;
  onCopyObject: (obj: BucketObject) => void;
  onPresignObject: (obj: BucketObject) => void;
  onDeleteObject: (obj: BucketObject) => void;
}

export function ObjectBrowserRows({
  rows,
  selectedBucket,
  loadingObjects,
  locale,
  onNavigatePrefix,
  onCopyObject,
  onPresignObject,
  onDeleteObject,
}: ObjectBrowserRowsProps) {
  if (rows.length === 0) {
    return (
      <TableRow>
        <TableCell colSpan={4} className="py-8 text-center text-xs text-[#595959]">
          {loadingObjects ? 'Loading objects...' : 'No objects in this prefix.'}
        </TableCell>
      </TableRow>
    );
  }

  return (
    <>
      {rows.map((row) =>
        row.kind === 'prefix' ? (
          <TableRow key={`p-${row.fullPrefix}`}>
            <TableCell colSpan={4}>
              <button
                type="button"
                onClick={() => onNavigatePrefix(row.fullPrefix)}
                className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-[#161616] hover:underline"
              >
                <Folder className="h-3.5 w-3.5 text-[#595959]" />
                <span>{row.name}</span>
                <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
              </button>
            </TableCell>
          </TableRow>
        ) : (
          <TableRow key={`o-${row.obj.key}`}>
            <TableCell className="font-mono-gamja text-xs">{row.name}</TableCell>
            <TableCell className="font-mono-gamja text-xs tabular-nums">
              {byteText(row.obj.size)}
            </TableCell>
            <TableCell className="font-mono-gamja text-xs tabular-nums text-[#595959]">
              {formatUnixUtc(row.obj.modified_unix_seconds)}
            </TableCell>
            <TableCell className="text-right">
              <div className="inline-flex items-center gap-1">
                {row.obj.version && (
                  <a
                    href={`/console/api/user/objects/download?${new URLSearchParams({
                      share: selectedBucket,
                      path: row.obj.key,
                      version: row.obj.version,
                    }).toString()}`}
                    download
                    aria-label={`Download ${row.obj.key}`}
                    className="inline-flex h-7 w-7 items-center justify-center rounded-md text-[#595959] transition-gamja-fast hover:bg-[#f3f3f3] hover:text-[#161616]"
                  >
                    <Download className="h-3.5 w-3.5" />
                  </a>
                )}
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7 text-[#595959] hover:text-[#161616]"
                  onClick={() => onCopyObject(row.obj)}
                  aria-label={`Copy ${row.obj.key}`}
                  title={t('user.copy', undefined, locale)}
                >
                  <Files className="h-3.5 w-3.5" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7 text-[#595959] hover:text-[#161616]"
                  onClick={() => onPresignObject(row.obj)}
                  aria-label={`Presign ${row.obj.key}`}
                  title={t('user.presign', undefined, locale)}
                >
                  <Link2 className="h-3.5 w-3.5" />
                </Button>
                {row.obj.can_delete && (
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                    onClick={() => onDeleteObject(row.obj)}
                    aria-label={`Delete ${row.obj.key}`}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            </TableCell>
          </TableRow>
        ),
      )}
    </>
  );
}
