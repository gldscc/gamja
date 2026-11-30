import * as React from 'react';
import { AdminBranchPanel } from '@/components/admin/AdminBranchPanel';
import { AdminProjectionPanel } from '@/components/admin/AdminProjectionPanel';
import {
  loadIlmPolicies,
  loadNodeSnapshotSafe,
  loadQuotas,
} from '@/components/admin/adminApi';
import type {
  AdminViewsSharedProps,
  IlmPolicy,
  TenantQuota,
} from '@/components/admin/types';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import type { Snapshot } from '@/lib/types';
import { StorageOverviewTab } from './data/StorageOverviewTab';
import { TablesVectorTab } from './data/TablesVectorTab';

export function DataView({
  snapshot,
  csrfToken,
  onOpenDetail,
  onTriggerAdminOp,
}: AdminViewsSharedProps) {
  const [tab, setTab] = React.useState<'tables' | 'storage'>('tables');
  const [nodeSnap, setNodeSnap] = React.useState<Snapshot | null>(null);
  const [quotas, setQuotas] = React.useState<TenantQuota[]>([]);
  const [ilmPolicies, setIlmPolicies] = React.useState<IlmPolicy[]>([]);

  const refreshOps = React.useCallback(async () => {
    const [snapRes, quotaRes, ilmRes] = await Promise.allSettled([
      loadNodeSnapshotSafe(),
      loadQuotas(),
      loadIlmPolicies(),
    ]);
    if (snapRes.status === 'fulfilled' && snapRes.value) setNodeSnap(snapRes.value);
    if (quotaRes.status === 'fulfilled') setQuotas(quotaRes.value);
    if (ilmRes.status === 'fulfilled') setIlmPolicies(ilmRes.value);
  }, []);

  React.useEffect(() => {
    void refreshOps();
  }, [refreshOps, snapshot.captured_at_ms]);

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
      <AdminBranchPanel
        csrfToken={csrfToken}
        defaultScopeKind={tab === 'tables' ? 'table' : 'bucket'}
        refreshSignal={snapshot.captured_at_ms}
      />
      <AdminProjectionPanel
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
