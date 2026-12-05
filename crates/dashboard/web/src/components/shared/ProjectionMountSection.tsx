import type { Locale } from '@/lib/types';
import { ProjectionMountDialog } from './ProjectionMountDialog';
import { ProjectionStatusCard } from './ProjectionStatusCard';
import {
  formatProjectionSource,
  useProjectionMount,
  type ProjectionMountTarget,
} from './useProjectionMount';

export { formatProjectionSource, type ProjectionMountTarget };

export interface ProjectionMountSectionProps {
  csrfToken: string;
  locale: Locale;
  sourceKind: 's3_bucket' | 'oci_repository_tag';
  defaultTarget?: ProjectionMountTarget | null;
  mountOpen: boolean;
  onMountOpenChange: (open: boolean) => void;
}

export function ProjectionMountSection({
  csrfToken,
  locale,
  sourceKind,
  defaultTarget,
  mountOpen,
  onMountOpenChange,
}: ProjectionMountSectionProps) {
  const state = useProjectionMount({
    csrfToken,
    sourceKind,
    defaultTarget,
    mountOpen,
    onMountOpenChange,
  });

  return (
    <>
      <ProjectionStatusCard
        locale={locale}
        projections={state.visibleProjections}
        endpoints={state.endpoints}
        page={state.page}
        pageSize={state.pageSize}
        busy={state.busy}
        onPageChange={state.setPage}
        onPageSizeChange={state.setPageSize}
        onCopyExportPath={state.copyExportPath}
        onUnmount={(id) => void state.handleUnmount(id)}
      />

      <ProjectionMountDialog
        open={mountOpen}
        onOpenChange={onMountOpenChange}
        locale={locale}
        sourceKind={sourceKind}
        busy={state.busy}
        projectionId={state.projectionId}
        onProjectionIdChange={state.setProjectionId}
        targetName={state.targetName}
        onTargetNameChange={state.setTargetName}
        prefixOrRef={state.prefixOrRef}
        onPrefixOrRefChange={state.setPrefixOrRef}
        exportPath={state.exportPath}
        onExportPathChange={state.setExportPath}
        modeKind={state.modeKind}
        onModeKindChange={state.setModeKind}
        branchId={state.branchId}
        onBranchIdChange={state.setBranchId}
        onSubmit={state.handleMount}
      />
    </>
  );
}
