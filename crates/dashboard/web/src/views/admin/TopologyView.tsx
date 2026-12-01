import * as React from 'react';
import { KeyRound } from 'lucide-react';
import { loadTopologyExtras } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps, ExtendedErasureStatus } from '@/components/admin/types';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import type { PreflightReport } from '@/lib/types';
import { ErasureAndTiersSection } from './topology/ErasureAndTiersSection';
import { JoinTokensCard } from './topology/JoinTokensCard';
import { NodesTableCard } from './topology/NodesTableCard';
import { ReplicaGroupsCard } from './topology/ReplicaGroupsCard';
import { deriveFallbackErasure } from './topology/erasureFallback';

export function TopologyView({
  snapshot,
  onOpenDetail,
  onTriggerAdminOp,
}: AdminViewsSharedProps) {
  const [tab, setTab] = React.useState<'nodes' | 'tiers'>('nodes');
  const [erasure, setErasure] = React.useState<ExtendedErasureStatus | null>(null);
  const [preflight, setPreflight] = React.useState<PreflightReport | null>(null);

  React.useEffect(() => {
    let active = true;
    void loadTopologyExtras().then((res) => {
      if (!active) return;
      if (res.erasure) setErasure(res.erasure);
      if (res.preflight) setPreflight(res.preflight);
    });
    return () => {
      active = false;
    };
  }, [snapshot.captured_at_ms]);

  const resolvedErasure = erasure ?? deriveFallbackErasure(snapshot.agents);

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v as 'nodes' | 'tiers')}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabsList>
          <TabsTrigger value="nodes">Nodes</TabsTrigger>
          <TabsTrigger value="tiers">Tiers & Placement</TabsTrigger>
        </TabsList>

        <Button
          variant="primary"
          size="sm"
          onClick={() =>
            onTriggerAdminOp({
              action: 'join_token_issue',
              role: 'agent',
              ttl_secs: 3600,
              max_uses: 1,
            })
          }
        >
          <KeyRound className="h-3.5 w-3.5" />
          <span>Join Token</span>
        </Button>
      </div>

      <TabsContent value="nodes" className="space-y-4">
        <NodesTableCard
          agents={snapshot.agents}
          onOpenDetail={onOpenDetail}
          onTriggerAdminOp={onTriggerAdminOp}
        />
        <JoinTokensCard
          tokens={snapshot.join_tokens}
          onTriggerAdminOp={onTriggerAdminOp}
        />
      </TabsContent>

      <TabsContent value="tiers" className="space-y-4">
        <ErasureAndTiersSection
          agents={snapshot.agents}
          resolvedErasure={resolvedErasure}
          preflight={preflight}
          onTriggerAdminOp={onTriggerAdminOp}
        />
        <ReplicaGroupsCard
          groups={snapshot.replica_groups}
          defaultErasureLayout={resolvedErasure.parity_layout}
          onTriggerAdminOp={onTriggerAdminOp}
        />
      </TabsContent>
    </Tabs>
  );
}
