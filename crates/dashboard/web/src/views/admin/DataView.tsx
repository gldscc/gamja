import * as React from 'react';
import { BranchPanel } from '@/components/admin/BranchPanel';
import { ProjectionPanel } from '@/components/admin/ProjectionPanel';
import { loadIlmPolicies, loadQuotas } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useResource } from '@/hooks/useResource';
import { getSnapshot } from '@/lib/api';
import { StorageOverviewTab } from './data/StorageOverviewTab';
import { TablesVectorTab } from './data/TablesVectorTab';

export function DataView({
  snapshot,
  csrfToken,
  onOpenDetail,
  onTriggerAdminOp,
}: AdminViewsSharedProps) {
  const [tab, setTab] = React.useState<'tables' | 'storage'>('tables');
  const refreshKey = snapshot.captured_at_ms;
  const nodeSnap = useResource(() => getSnapshot(), [refreshKey]);
  const quotas = useResource(loadQuotas, [refreshKey]);
  const ilmPolicies = useResource(loadIlmPolicies, [refreshKey]);

  const refreshOps = React.useCallback(async () => {
    await Promise.all([nodeSnap.reload(), quotas.reload(), ilmPolicies.reload()]);
  }, [nodeSnap.reload, quotas.reload, ilmPolicies.reload]);

  return (
    <div className="space-y-4">
      <Tabs value={tab} onValueChange={(v) => setTab(v as 'tables' | 'storage')}>
        <TabsList>
          <TabsTrigger value="tables">Tables & Vector</TabsTrigger>
          <TabsTrigger value="storage">S3 · CSI · Registry</TabsTrigger>
        </TabsList>

        <TabsContent value="tables" className="space-y-4">
          <TablesVectorTab
            snapshot={snapshot}
            csrfToken={csrfToken}
            onOpenDetail={onOpenDetail}
            onTriggerAdminOp={onTriggerAdminOp}
          />
        </TabsContent>

        <TabsContent value="storage" className="space-y-4">
          <StorageOverviewTab
            snapshot={snapshot}
            nodeSnap={nodeSnap}
            quotas={quotas}
            ilmPolicies={ilmPolicies}
            csrfToken={csrfToken}
            onRefreshOps={refreshOps}
          />
        </TabsContent>
      </Tabs>
      <BranchPanel
        csrfToken={csrfToken}
        defaultScopeKind={tab === 'tables' ? 'table' : 'bucket'}
        refreshSignal={snapshot.captured_at_ms}
      />
      <ProjectionPanel
        csrfToken={csrfToken}
        refreshSignal={snapshot.captured_at_ms}
      />
      <AutoRagPanel
        scope="admin"
        csrfToken={csrfToken}
        refreshSignal={snapshot.captured_at_ms}
      />
    </div>
  );
}
