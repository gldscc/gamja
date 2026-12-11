import type * as React from 'react';
import type { Resource } from '@/hooks/useResource';
import { EmptyState, type EmptyStateProps } from './EmptyState';
import { ErrorState } from './ErrorState';
import { SkeletonLines } from './Skeleton';
import { StaleNotice } from './StaleNotice';

export interface ResourceViewProps<T> {
  resource: Resource<T>;
  /** What the resource is, used in error and stale messages (e.g. "Hooks"). */
  subject: string;
  children: (data: T) => React.ReactNode;
  isEmpty?: (data: T) => boolean;
  empty?: EmptyStateProps;
  loading?: React.ReactNode;
  className?: string;
}

/**
 * Single rendering entry point for a `Resource`: skeleton on first load, a
 * persistent error panel when there is no data, a stale notice above the last
 * good data when a refresh fails, and an explicit empty state.
 */
export function ResourceView<T>({
  resource,
  subject,
  children,
  isEmpty,
  empty,
  loading,
  className,
}: ResourceViewProps<T>) {
  const { status, data, error, updatedAt, refreshing, reload } = resource;
  const retry = () => void reload();

  if (data === undefined) {
    if (status === 'error' && error) {
      return (
        <ErrorState
          error={error}
          subject={subject}
          onRetry={retry}
          retrying={refreshing}
          className={className}
        />
      );
    }
    return <div className={className}>{loading ?? <SkeletonLines />}</div>;
  }

  const body = isEmpty?.(data) ? <EmptyState {...empty} /> : children(data);
  // Keep the notice slot and content parent stable during refresh failure and recovery.
  const content = (
    <>
      {status === 'error' && error && (
        <StaleNotice
          error={error}
          subject={subject}
          updatedAt={updatedAt}
          onRetry={retry}
          retrying={refreshing}
          className="mb-3"
        />
      )}
      {body}
    </>
  );
  return className ? <div className={className}>{content}</div> : content;
}
