import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { BranchTimeTravelBar } from '@/components/shared/BranchTimeTravelBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { BucketListPanel } from '@/components/user/buckets/BucketListPanel';
import { BucketMetricsCards } from '@/components/user/buckets/BucketMetricsCards';
import { ObjectActionDialogs } from '@/components/user/buckets/ObjectActionDialogs';
import { ObjectBrowserPanel } from '@/components/user/buckets/ObjectBrowserPanel';
import type { Locale } from '@/lib/types';
import { useBucketsView } from './useBucketsView';

export interface BucketsViewProps {
  csrfToken: string;
  locale: Locale;
  selectedBucket: string | null;
  onSelectBucket: (bucket: string | null) => void;
  onBucketsLoaded?: (buckets: string[]) => void;
}

export function BucketsView({
  csrfToken,
  locale,
  selectedBucket,
  onSelectBucket,
  onBucketsLoaded,
}: BucketsViewProps) {
  const state = useBucketsView({ csrfToken, selectedBucket, onBucketsLoaded });

  if (!selectedBucket) {
    return (
      <div className="space-y-4">
        <BucketListPanel
          buckets={state.buckets}
          containers={state.containers}
          canCreateBucket={state.canCreateBucket}
          s3Endpoint={state.s3Endpoint}
          usage={state.usage}
          loadingBuckets={state.loadingBuckets}
          bucketsError={state.bucketsError}
          bucketsUpdatedAt={state.bucketsUpdatedAt}
          usageError={state.usageError}
          csrfToken={csrfToken}
          locale={locale}
          onSelectBucket={onSelectBucket}
          onMountBucket={state.openMountForBucket}
          onRefresh={state.loadBuckets}
        />

        <ProjectionMountSection
          csrfToken={csrfToken}
          locale={locale}
          sourceKind="s3_bucket"
          defaultTarget={
            state.mountTargetBucket
              ? { kind: 's3_bucket', bucketOrRepo: state.mountTargetBucket, prefixOrRef: '' }
              : null
          }
          mountOpen={state.mountOpen}
          onMountOpenChange={state.setMountOpen}
        />

        <AutoRagPanel
          scope="user"
          csrfToken={csrfToken}
          locale={locale}
          availableBuckets={state.buckets}
        />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <BucketMetricsCards
        selectedBucket={selectedBucket}
        usage={state.usage}
        bucketSummary={state.bucketSummary}
      />

      <BranchTimeTravelBar
        csrfToken={csrfToken}
        locale={locale}
        scope={{ kind: 'bucket', target: selectedBucket }}
        selectedBranch={state.selectedBranch}
        onSelectBranch={state.setSelectedBranch}
        asOfInput={state.asOfInput}
        onAsOfInputChange={state.setAsOfInput}
      />

      <ObjectBrowserPanel
        selectedBucket={selectedBucket}
        prefix={state.prefix}
        prefixInput={state.prefixInput}
        onPrefixInputChange={state.setPrefixInput}
        onNavigatePrefix={state.navigatePrefix}
        catalogPage={state.catalogPage}
        loadingObjects={state.loadingObjects}
        objectPage={state.objectPage}
        onObjectPageChange={state.setObjectPage}
        uploadProgress={state.uploadProgress}
        uploadStatusText={state.uploadStatusText}
        onUploadFile={state.performUpload}
        onCancelUpload={state.cancelUpload}
        pendingUploads={state.pendingUploads}
        onDiscardUpload={state.handleDiscardUpload}
        s3Endpoint={state.s3Endpoint}
        locale={locale}
        onBackToBuckets={() => onSelectBucket(null)}
        onMountBucket={() => state.openMountForBucket(selectedBucket)}
        onOpenMkdir={() => state.setMkdirOpen(true)}
        onRefresh={() => state.loadObjects(selectedBucket, state.prefix)}
        onCopyObject={state.setCopyTarget}
        onPresignObject={state.setPresignTarget}
        onDeleteObject={state.setDeleteObjTarget}
      />

      <ProjectionMountSection
        csrfToken={csrfToken}
        locale={locale}
        sourceKind="s3_bucket"
        defaultTarget={{
          kind: 's3_bucket',
          bucketOrRepo: state.mountTargetBucket ?? selectedBucket,
          prefixOrRef: state.prefix,
        }}
        mountOpen={state.mountOpen}
        onMountOpenChange={state.setMountOpen}
      />

      <AutoRagPanel
        scope="user"
        csrfToken={csrfToken}
        locale={locale}
        defaultBucket={selectedBucket}
        availableBuckets={state.buckets}
      />

      <ObjectActionDialogs
        selectedBucket={selectedBucket}
        prefix={state.prefix}
        buckets={state.buckets}
        csrfToken={csrfToken}
        locale={locale}
        mkdirOpen={state.mkdirOpen}
        onMkdirOpenChange={state.setMkdirOpen}
        deleteObjTarget={state.deleteObjTarget}
        onDeleteObjTargetChange={state.setDeleteObjTarget}
        copyTarget={state.copyTarget}
        onCopyTargetChange={state.setCopyTarget}
        presignTarget={state.presignTarget}
        onPresignTargetChange={state.setPresignTarget}
        onReloadObjects={() => state.loadObjects(selectedBucket, state.prefix)}
      />
    </div>
  );
}
