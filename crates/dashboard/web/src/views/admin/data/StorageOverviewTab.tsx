import type { IlmPolicy, TenantQuota } from '@/components/admin/types';
import type { ClusterSnapshot, Snapshot } from '@/lib/types';
import { IlmPolicyCard } from './IlmPolicyCard';
import { StorageSpacesSection } from './StorageSpacesSection';
import { TenantQuotaCard } from './TenantQuotaCard';

interface StorageOverviewTabProps {
  snapshot: ClusterSnapshot;
  nodeSnap: Snapshot | null;
  quotas: TenantQuota[];
  ilmPolicies: IlmPolicy[];
  csrfToken: string;
  onRefreshOps: () => Promise<void>;
}

export function StorageOverviewTab({
  snapshot,
  nodeSnap,
  quotas,
  ilmPolicies,
  csrfToken,
  onRefreshOps,
}: StorageOverviewTabProps) {
  return (
    <div className="space-y-4">
      <StorageSpacesSection snapshot={snapshot} nodeSnap={nodeSnap} />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <TenantQuotaCard
          quotas={quotas}
          csrfToken={csrfToken}
          onSaved={onRefreshOps}
        />

        <IlmPolicyCard
          ilmPolicies={ilmPolicies}
          csrfToken={csrfToken}
          onSaved={onRefreshOps}
        />
      </div>
    </div>
  );
}
