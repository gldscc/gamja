import { t } from '@/lib/i18n';
import * as React from 'react';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { StaleNotice } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import { getSnapshot } from '@/lib/api';
import { ClusterHealthPanel } from './overview/ClusterHealthPanel';
import { computeClusterHealth } from './overview/clusterHealth';
import { OverviewChartsGrid } from './overview/OverviewChartsGrid';
import { OverviewKpiGrid } from './overview/OverviewKpiGrid';
import { computeOverviewMetrics } from './overview/overviewMetrics';

export function OverviewView({
  snapshot,
  telemetry,
  telemetrySync,
  onOpenDetail,
  onNavigate,
  onRefresh,
}: AdminViewsSharedProps) {
  const nodeSnap = useResource(getSnapshot, [], { pollKey: snapshot.captured_at_ms });

  const metrics = React.useMemo(
    () => computeOverviewMetrics(snapshot, telemetry, nodeSnap.data ?? null),
    [snapshot, telemetry, nodeSnap.data],
  );

  const health = React.useMemo(() => computeClusterHealth(snapshot), [snapshot]);

  return (
    <div className="space-y-4">
      <ClusterHealthPanel health={health} onOpenDetail={onOpenDetail} onNavigate={onNavigate} />
      {telemetrySync.error && (
        <StaleNotice
          error={telemetrySync.error}
          subject={t('overview.cluster_telemetry')}
          updatedAt={telemetrySync.updatedAt}
          onRetry={onRefresh}
        />
      )}
      {nodeSnap.error && (
        <StaleNotice
          error={nodeSnap.error}
          subject={t('overview.node_telemetry')}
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
