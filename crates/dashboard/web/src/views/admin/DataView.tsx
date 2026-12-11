import * as React from 'react';
import { BranchPanel } from '@/components/admin/BranchPanel';
import { ProjectionPanel } from '@/components/admin/ProjectionPanel';
import { loadIlmPolicies, loadQuotas } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { VectorWorkbench } from '@/components/admin/VectorWorkbench';
import { PageTabs } from '@/components/layout/PageTabs';
import { TabsContent } from '@/components/ui/tabs';
import { t } from '@/lib/i18n';
import { useResource } from '@/hooks/useResource';
import { getSnapshot } from '@/lib/api';
import { StorageOverviewTab } from './data/StorageOverviewTab';
import { TablesVectorTab } from './data/TablesVectorTab';

type DataTab = 'tables' | 'query' | 'storage' | 'branches' | 'projections' | 'autorag';

export function DataView({
  snapshot,
  csrfToken,
  onOpenDetail,
  onTriggerAdminOp,
}: AdminViewsSharedProps) {
  const [tab, setTab] = React.useState<DataTab>('tables');
  const refreshKey = snapshot.captured_at_ms;
  const nodeSnap = useResource(getSnapshot, [], { pollKey: refreshKey });
  const quotas = useResource(loadQuotas, [], { pollKey: refreshKey });
  const ilmPolicies = useResource(loadIlmPolicies, [], { pollKey: refreshKey });

  const refreshOps = React.useCallback(async () => {
    await Promise.all([nodeSnap.reload(), quotas.reload(), ilmPolicies.reload()]);
  }, [nodeSnap.reload, quotas.reload, ilmPolicies.reload]);

  return (
    <PageTabs
      value={tab}
      onValueChange={setTab}
      label={t('data.sections')}
      tabs={[
        { value: 'tables', label: t('data.tab_tables') },
        { value: 'query', label: t('data.tab_query') },
        { value: 'storage', label: t('data.tab_storage') },
        { value: 'branches', label: t('data.tab_branches') },
        { value: 'projections', label: t('data.tab_projections') },
        { value: 'autorag', label: t('data.tab_autorag') },
      ]}
    >
      <TabsContent value="tables" className="space-y-4">
        <TablesVectorTab
          snapshot={snapshot}
          onOpenDetail={onOpenDetail}
          onTriggerAdminOp={onTriggerAdminOp}
        />
      </TabsContent>

      <TabsContent value="query" className="space-y-4">
        <VectorWorkbench tables={snapshot.tables} csrfToken={csrfToken} />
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

      <TabsContent value="branches" className="space-y-4">
        <BranchPanel csrfToken={csrfToken} defaultScopeKind="table" refreshSignal={refreshKey} />
      </TabsContent>

      <TabsContent value="projections" className="space-y-4">
        <ProjectionPanel csrfToken={csrfToken} refreshSignal={refreshKey} />
      </TabsContent>

      <TabsContent value="autorag" className="space-y-4">
        <AutoRagPanel scope="admin" csrfToken={csrfToken} refreshSignal={refreshKey} />
      </TabsContent>
    </PageTabs>
  );
}
