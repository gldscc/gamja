import * as React from 'react';
import { loadNodeSnapshotSafe } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import type { Snapshot } from '@/lib/types';
import { OverviewChartsGrid } from './overview/OverviewChartsGrid';
import { OverviewKpiGrid } from './overview/OverviewKpiGrid';
import { computeOverviewMetrics } from './overview/overviewMetrics';

export function OverviewView({
  snapshot,
  telemetry,
  onOpenDetail,
}: AdminViewsSharedProps) {
  const [nodeSnap, setNodeSnap] = React.useState<Snapshot | null>(null);

  React.useEffect(() => {
    let active = true;
    void loadNodeSnapshotSafe().then((res) => {
      if (active && res) setNodeSnap(res);
    });
    return () => {
      active = false;
    };
  }, [snapshot.captured_at_ms]);

  const metrics = React.useMemo(
    () => computeOverviewMetrics(snapshot, telemetry, nodeSnap),
    [snapshot, telemetry, nodeSnap],
  );

  return (
    <div className="space-y-4">
      <OverviewKpiGrid metrics={metrics} />
      <OverviewChartsGrid
        metrics={metrics}
        quorumSize={snapshot.quorum_size}
        onOpenDetail={onOpenDetail}
      />
    </div>
  );
}
