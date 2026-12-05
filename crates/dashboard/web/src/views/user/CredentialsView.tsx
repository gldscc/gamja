import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { getUserEndpoints, getUserUsage } from '@/lib/api';
import type {
  Locale,
  Session,
  UserEndpointsResponse,
  UserUsageResponse,
} from '@/lib/types';
import { EffectiveRbacRulesCard } from './credentials/EffectiveRbacRulesCard';
import { IdentityAndRbacCards } from './credentials/IdentityAndRbacCards';
import { ServiceEndpointsCard } from './credentials/ServiceEndpointsCard';
import { StsCredentialsCard } from './credentials/StsCredentialsCard';
import { UsageBreakdownSection } from './credentials/UsageBreakdownSection';
import { t } from '@/lib/i18n';

export interface CredentialsViewProps {
  session: Session;
  locale: Locale;
}

export function CredentialsView({ session, locale }: CredentialsViewProps) {
  const { toast } = useToast();
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [endpoints, setEndpoints] = React.useState<UserEndpointsResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const loadReq = useLatestRequest();

  const loadData = React.useCallback(async () => {
    setLoading(true);
    await loadReq.run(
      () => Promise.allSettled([getUserUsage(), getUserEndpoints()]),
      ([usageRes, epRes]) => {
        if (usageRes.status === 'fulfilled') {
          setUsage(usageRes.value);
        } else {
          toast(t('credentials.usage_unavailable', undefined, locale), 'warning');
        }
        if (epRes.status === 'fulfilled') {
          setEndpoints(epRes.value);
        }
      },
      undefined,
      () => setLoading(false),
    );
  }, [loadReq, toast, locale]);

  React.useEffect(() => {
    void loadData();
  }, [loadData]);

  return (
    <div className="space-y-4">
      <IdentityAndRbacCards session={session} />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <StsCredentialsCard csrfToken={session.csrf_token} locale={locale} />
        <ServiceEndpointsCard endpoints={endpoints} />
      </div>

      <UsageBreakdownSection
        usage={usage}
        loading={loading}
        locale={locale}
        onRefresh={() => void loadData()}
      />

      <EffectiveRbacRulesCard rules={session.viewer_range?.rules ?? []} />
    </div>
  );
}
