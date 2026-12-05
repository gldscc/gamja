import * as React from 'react';
import { KeyRound } from 'lucide-react';
import { loadTopologyExtras } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps, ExtendedErasureStatus } from '@/components/admin/types';
import { Button } from '@/components/ui/button';
import { PageTabs } from '@/components/layout/PageTabs';
import { TabsContent } from '@/components/ui/tabs';
import { t } from '@/lib/i18n';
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
    <PageTabs
      value={tab}
      onValueChange={setTab}
      label={t('topology.sections')}
      tabs={[
        { value: 'nodes', label: t('topology.tab_nodes') },
        { value: 'tiers', label: t('topology.tab_tiers') },
      ]}
      actions={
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
          icon={KeyRound}
        >
          {t('topology.join_token')}
        </Button>
      }
    >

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
    </PageTabs>
  );
}
