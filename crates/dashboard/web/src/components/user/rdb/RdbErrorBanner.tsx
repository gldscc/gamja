import { AlertCircle } from 'lucide-react';
import { ApiError } from '@/lib/api/client';

export interface RdbErrorBannerProps {
  error: Error;
  title?: string;
}

export function RdbErrorBanner({ error, title }: RdbErrorBannerProps) {
  const apiErr = error instanceof ApiError ? error : null;
  const heading =
    title ??
    (apiErr?.code === 'AccessDenied' || apiErr?.status === 403
      ? 'Access denied'
      : apiErr?.code === 'ReadOnlyTransaction'
        ? 'Read-only transaction'
        : apiErr?.code === 'StatementTimeout'
          ? 'Statement timed out'
          : 'RDB request failed');

  return (
    <div
      role="alert"
      className="flex items-start gap-2.5 rounded-lg border border-danger-line bg-danger-bg px-3.5 py-3 text-sm text-danger-strong"
    >
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-danger" />
      <div className="min-w-0 flex-1 space-y-1">
        <div className="font-medium">{heading}</div>
        <div className="text-xs break-words">{error.message}</div>
        {apiErr?.requestId && (
          <div className="font-code text-2xs text-danger-strong">
            Request ID: {apiErr.requestId}
          </div>
        )}
      </div>
    </div>
  );
}
