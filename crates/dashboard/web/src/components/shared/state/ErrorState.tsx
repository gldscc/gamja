import { AlertCircle, RotateCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { ApiError } from '@/lib/api';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import { loadErrorDetail } from './loadErrorText';

export interface ErrorStateProps {
  error: Error;
  /** What failed to load, e.g. "Buckets". */
  subject?: string;
  onRetry?: () => void;
  retrying?: boolean;
  className?: string;
}

/** Persistent inline failure panel for a load that produced no usable data. */
export function ErrorState({ error, subject, onRetry, retrying, className }: ErrorStateProps) {
  return (
    <div
      role="alert"
      className={cn(
        'flex flex-col items-center gap-2 rounded-lg border border-danger-line bg-danger-bg px-4 py-6 text-center',
        className,
      )}
    >
      <AlertCircle className="h-5 w-5 text-danger" />
      <div className="text-sm font-medium text-danger-strong">
        {subject ? t('state.load_failed', { subject }) : t('state.load_failed_generic')}
      </div>
      <div className="max-w-md text-xs text-danger-strong">
        {loadErrorDetail(error)}
        {error instanceof ApiError && (
          <span className="ml-1 font-mono-gamja text-2xs">(HTTP {error.status})</span>
        )}
      </div>
      {onRetry && (
        <Button size="sm" variant="secondary" onClick={onRetry} disabled={retrying} className="mt-1">
          <RotateCw className={cn('h-3.5 w-3.5', retrying && 'animate-spin')} />
          {t('state.try_again')}
        </Button>
      )}
    </div>
  );
}
