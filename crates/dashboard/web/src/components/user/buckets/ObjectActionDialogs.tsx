import type { BucketObject, Locale } from '@/lib/types';
import { CopyObjectDialog } from './CopyObjectDialog';
import { CreateFolderDialog } from './CreateFolderDialog';
import { DeleteObjectDialog } from './DeleteObjectDialog';
import { PresignObjectDialog } from './PresignObjectDialog';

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
  return (
    <>
      <CreateFolderDialog
        selectedBucket={selectedBucket}
        prefix={prefix}
        csrfToken={csrfToken}
        locale={locale}
        open={mkdirOpen}
        onOpenChange={onMkdirOpenChange}
        onReloadObjects={onReloadObjects}
      />

      <DeleteObjectDialog
        selectedBucket={selectedBucket}
        csrfToken={csrfToken}
        locale={locale}
        target={deleteObjTarget}
        onTargetChange={onDeleteObjTargetChange}
        onReloadObjects={onReloadObjects}
      />

      <CopyObjectDialog
        selectedBucket={selectedBucket}
        buckets={buckets}
        csrfToken={csrfToken}
        locale={locale}
        target={copyTarget}
        onTargetChange={onCopyTargetChange}
        onReloadObjects={onReloadObjects}
      />

      <PresignObjectDialog
        selectedBucket={selectedBucket}
        csrfToken={csrfToken}
        locale={locale}
        target={presignTarget}
        onTargetChange={onPresignTargetChange}
      />
    </>
  );
}
