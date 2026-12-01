import { Shield, UserCheck } from 'lucide-react';
import { KeyValueRow } from '@/components/shared/KeyValueRow';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { utcTimestamp } from '@/lib/format';
import type { Session } from '@/lib/types';

export interface IdentityAndRbacCardsProps {
  session: Session;
}

export function IdentityAndRbacCards({ session }: IdentityAndRbacCardsProps) {
  const vr = session.viewer_range;
  const roles =
    session.role ||
    (vr?.roles?.length ? vr.roles.join(', ') : session.is_admin ? 'Admin' : 'User');
  const groups = vr?.groups?.length ? vr.groups.join(', ') : '-';
  const directoryState = vr?.scim_managed
    ? vr.scim_active
      ? 'SCIM Active'
      : 'SCIM Suspended'
    : 'Direct / Local';

  const bucketsScope = vr?.spaces?.buckets
    ? `${vr.spaces.buckets.count} (${vr.spaces.buckets.accessible ? 'accessible' : 'none'})`
    : '-';
  const filesScope = vr?.spaces?.files
    ? `${vr.spaces.files.count} (${vr.spaces.files.accessible ? 'accessible' : 'none'})`
    : '-';
  const registryScope = vr?.spaces?.registry
    ? vr.spaces.registry.accessible
      ? vr.spaces.registry.can_push
        ? 'pull & push'
        : 'pull only'
      : 'none'
    : '-';

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <UserCheck className="h-4 w-4 text-[#595959]" />
            <span>Principal Identity</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="py-2">
          <KeyValueRow
            label="Principal ID"
            value={session.principal || '-'}
            mono
            valueClassName="font-semibold"
            className="items-center py-2.5"
          />
          {vr?.display_name && (
            <KeyValueRow
              label="Display Name"
              value={vr.display_name}
              className="items-center py-2.5"
            />
          )}
          {vr?.email && (
            <KeyValueRow
              label="Email"
              value={vr.email}
              mono
              className="items-center py-2.5"
            />
          )}
          <KeyValueRow
            label="Provider"
            value={vr?.provider || session.provider || 'local'}
            mono
            valueClassName="uppercase"
            className="items-center py-2.5"
          />
          <KeyValueRow
            label="Directory"
            value={directoryState}
            className="items-center py-2.5"
          />
          <KeyValueRow
            label="Session Expires"
            value={utcTimestamp(session.expires_at * 1000)}
            mono
            className="items-center py-2.5"
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-[#595959]" />
            <span>RBAC Scopes & Permissions</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="py-2">
          <KeyValueRow
            label="Access Level"
            value={vr?.access_level || (session.is_admin ? 'full_admin' : 'user')}
            mono
            valueClassName="font-semibold"
            className="items-center py-2.5"
          />
          <KeyValueRow label="Roles" value={roles} mono className="items-center py-2.5" />
          <KeyValueRow label="Groups" value={groups} mono className="items-center py-2.5" />
          <KeyValueRow
            label="Buckets Scope"
            value={bucketsScope}
            mono
            className="items-center py-2.5"
          />
          <KeyValueRow
            label="File Shares Scope"
            value={filesScope}
            mono
            className="items-center py-2.5"
          />
          <KeyValueRow
            label="Registry Scope"
            value={registryScope}
            mono
            className="items-center py-2.5"
          />
        </CardContent>
      </Card>
    </div>
  );
}
