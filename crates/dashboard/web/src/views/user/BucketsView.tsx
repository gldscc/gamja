import * as React from 'react';
import { ArrowLeft } from 'lucide-react';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { BranchTimeTravelBar } from '@/components/shared/BranchTimeTravelBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { BucketListPanel } from '@/components/user/buckets/BucketListPanel';
import { BucketMetricsCards } from '@/components/user/buckets/BucketMetricsCards';
import { ObjectActionDialogs } from '@/components/user/buckets/ObjectActionDialogs';
import { ObjectBrowserPanel } from '@/components/user/buckets/ObjectBrowserPanel';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { useBucketsView } from './useBucketsView';

type BucketTab = 'objects' | 'projections' | 'autorag';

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
  const [tab, setTab] = React.useState<BucketTab>('objects');
  const [tabBucket, setTabBucket] = React.useState(selectedBucket);
  if (tabBucket !== selectedBucket) {
    // A different bucket opens on its objects unless a mount request picked the tab.
    setTabBucket(selectedBucket);
    if (!state.mountOpen) setTab('objects');
  }

  // Mounting lives on the Projections tab: open the bucket there with the dialog up.
  const mountBucket = (bucket: string) => {
    state.setMountOpen(true);
    setTab('projections');
    if (bucket !== selectedBucket) onSelectBucket(bucket);
  };

  if (!selectedBucket) {
    return (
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
        onMountBucket={mountBucket}
        onRefresh={state.loadBuckets}
      />
    );
  }

  return (
    <div className="space-y-4">
      <div className="space-y-1">
        <button
          type="button"
          onClick={() => onSelectBucket(null)}
          className="inline-flex items-center gap-1 text-xs text-muted transition-gamja-fast hover:text-ink"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          {t('buckets.back', undefined, locale)}
        </button>
        <h2 className="truncate font-code text-lg font-semibold text-ink">{selectedBucket}</h2>
      </div>

      <BucketMetricsCards
        selectedBucket={selectedBucket}
        usage={state.usage}
        bucketSummary={state.bucketSummary}
      />

      <Tabs value={tab} onValueChange={(value) => setTab(value as BucketTab)}>
        <TabsList aria-label={t('buckets.sections', undefined, locale)}>
          <TabsTrigger value="objects">{t('user.objects', undefined, locale)}</TabsTrigger>
          <TabsTrigger value="projections">{t('buckets.tab_projections', undefined, locale)}</TabsTrigger>
          <TabsTrigger value="autorag">{t('buckets.tab_autorag', undefined, locale)}</TabsTrigger>
        </TabsList>

        <TabsContent value="objects" className="space-y-4">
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
            scopeKey={state.scopeKey}
            selectedBucket={selectedBucket}
            prefix={state.prefix}
            prefixInput={state.prefixInput}
            onPrefixInputChange={state.setPrefixInput}
            onNavigatePrefix={state.navigatePrefix}
            catalogPage={state.catalogPage}
            loadingObjects={state.loadingObjects}
            objectsError={state.objectsError}
            objectsUpdatedAt={state.objectsUpdatedAt}
            objectPage={state.objectPage}
            onObjectPageChange={state.setObjectPage}
            uploadBusy={state.uploadBusy}
            uploadProgress={state.uploadProgress}
            uploadStatusText={state.uploadStatusText}
            onUploadFile={state.performUpload}
            onCancelUpload={state.cancelUpload}
            pendingUploads={state.pendingUploads}
            pendingUploadsError={state.pendingUploadsError}
            pendingUploadsUpdatedAt={state.pendingUploadsUpdatedAt}
            onDiscardUpload={state.handleDiscardUpload}
            s3Endpoint={state.s3Endpoint}
            locale={locale}
            onOpenMkdir={() => state.setMkdirOpen(true)}
            onRefresh={state.loadObjects}
            onCopyObject={state.setCopyTarget}
            onPresignObject={state.setPresignTarget}
            onDeleteObject={state.setDeleteObjTarget}
          />
        </TabsContent>

        <TabsContent value="projections">
          <ProjectionMountSection
            csrfToken={csrfToken}
            locale={locale}
            sourceKind="s3_bucket"
            defaultTarget={{
              kind: 's3_bucket',
              bucketOrRepo: selectedBucket,
              prefixOrRef: state.prefix,
            }}
            mountOpen={state.mountOpen}
            onMountOpenChange={state.setMountOpen}
            showMountAction
          />
        </TabsContent>

        <TabsContent value="autorag">
          <AutoRagPanel
            scope="user"
            csrfToken={csrfToken}
            locale={locale}
            defaultBucket={selectedBucket}
            availableBuckets={state.buckets}
          />
        </TabsContent>
      </Tabs>

      <ObjectActionDialogs
        key={state.scopeKey}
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
        onReloadObjects={state.loadObjects}
      />
    </div>
  );
}
