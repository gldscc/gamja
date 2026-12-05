import * as React from 'react';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { StaleNotice } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import { getSnapshot } from '@/lib/api';
import { OverviewChartsGrid } from './overview/OverviewChartsGrid';
import { OverviewKpiGrid } from './overview/OverviewKpiGrid';
import { computeOverviewMetrics } from './overview/overviewMetrics';

export function OverviewView({
  snapshot,
  telemetry,
  onOpenDetail,
}: AdminViewsSharedProps) {
  const nodeSnap = useResource(() => getSnapshot(), [snapshot.captured_at_ms]);

  const metrics = React.useMemo(
    () => computeOverviewMetrics(snapshot, telemetry, nodeSnap.data ?? null),
    [snapshot, telemetry, nodeSnap.data],
  );

  return (
    <div className="space-y-4">
      {nodeSnap.error && (
        <StaleNotice
          error={nodeSnap.error}
          subject="Node telemetry"
          updatedAt={nodeSnap.updatedAt}
          onRetry={() => void nodeSnap.reload()}
          retrying={nodeSnap.refreshing}
        />
      )}
      <OverviewKpiGrid metrics={metrics} />
      <OverviewChartsGrid
        metrics={metrics}
        quorumSize={snapshot.quorum_size}
        onOpenDetail={onOpenDetail}
      />
    </div>
  );
}
