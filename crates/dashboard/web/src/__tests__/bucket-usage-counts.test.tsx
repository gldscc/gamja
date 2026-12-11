import * as React from 'react';
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { BucketListPanel } from '@/components/user/buckets/BucketListPanel';
import { BucketMetricsCards } from '@/components/user/buckets/BucketMetricsCards';
import type { BucketQuotaIlmSummary, StorageSpaceUsage, UserUsageResponse } from '@/lib/types';

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

function makeSpace(overrides: Partial<StorageSpaceUsage> = {}): StorageSpaceUsage {
  return {
    kind: 'bucket',
    id: 'logs',
    name: 'logs',
    dataset: 1,
    logical_bytes: 2048,
    stored_bytes: null,
    item_count: 1500,
    truncated: false,
    read_only: false,
    owner: null,
    updated_at_ms: null,
    ...overrides,
  };
}

function makeUsage(spaces: StorageSpaceUsage[], summaryTruncated = false): UserUsageResponse {
  return {
    spaces,
    summary: {
      total_logical_bytes: 2048,
      total_stored_bytes: null,
      total_items: 1500,
      bucket_logical_bytes: 2048,
      share_logical_bytes: 0,
      registry_logical_bytes: 0,
      bucket_count: spaces.length,
      share_count: 0,
      registry_count: 0,
      truncated: summaryTruncated,
      captured_at_ms: 1_700_000_000_000,
    },
  };
}

describe('BucketListPanel bounded object counts', () => {
  it('renders lower-bound notation for both bytes and object counts when truncated, exact values when not, and preserves missing values', () => {
    const usage = makeUsage(
      [
        makeSpace({
          id: 'partial-bucket',
          name: 'partial-bucket',
          logical_bytes: 2048,
          item_count: 1500,
          truncated: true,
        }),
        makeSpace({
          id: 'exact-bucket',
          name: 'exact-bucket',
          logical_bytes: 4096,
          item_count: 250,
          truncated: false,
        }),
        makeSpace({
          id: 'missing-bucket',
          name: 'missing-bucket',
          logical_bytes: null,
          item_count: null,
          truncated: true,
        }),
      ],
      true,
    );

    wrap(
      <BucketListPanel
        buckets={['partial-bucket', 'exact-bucket', 'missing-bucket']}
        containers={[]}
        canCreateBucket={false}
        s3Endpoint="https://s3.gamja.local"
        usage={usage}
        loadingBuckets={false}
        bucketsError={null}
        bucketsUpdatedAt={null}
        usageError={null}
        csrfToken="csrf-token"
        locale="en"
        onSelectBucket={vi.fn()}
        onMountBucket={vi.fn()}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const partialRow = screen.getByRole('button', { name: 'partial-bucket' }).closest('tr')!;
    const partialCells = within(partialRow).getAllByRole('cell');
    expect(partialCells[1]).toHaveTextContent('>= 2.0 KiB');
    expect(partialCells[2]).toHaveTextContent('>= 1,500');

    const exactRow = screen.getByRole('button', { name: 'exact-bucket' }).closest('tr')!;
    const exactCells = within(exactRow).getAllByRole('cell');
    expect(exactCells[1]).toHaveTextContent(/^4\.0 KiB$/);
    expect(exactCells[2]).toHaveTextContent(/^250$/);

    const missingRow = screen.getByRole('button', { name: 'missing-bucket' }).closest('tr')!;
    const missingCells = within(missingRow).getAllByRole('cell');
    expect(missingCells[1]).toHaveTextContent(/^-$/);
    expect(missingCells[2]).toHaveTextContent(/^-$/);
  });
});

describe('BucketMetricsCards source-scoped truncation', () => {
  it('applies lower-bound notation to both bytes and object counts when falling back to truncated usage', () => {
    const usage = makeUsage([
      makeSpace({
        id: 'logs',
        name: 'logs',
        logical_bytes: 2048,
        item_count: 1500,
        truncated: true,
      }),
    ]);
    const bucketSummary: BucketQuotaIlmSummary = {
      bucket: 'logs',
      used_bytes: null,
      object_count: null,
      ilm_rules: [],
    };

    render(<BucketMetricsCards selectedBucket="logs" usage={usage} bucketSummary={bucketSummary} />);

    expect(screen.getByText('>= 2.0 KiB')).toBeInTheDocument();
    expect(screen.getByText('>= 1,500')).toBeInTheDocument();
  });

  it('does not mark exact bucketSummary values as truncated even when fallback usage is truncated', () => {
    const usage = makeUsage([
      makeSpace({
        id: 'logs',
        name: 'logs',
        logical_bytes: 2048,
        item_count: 1500,
        truncated: true,
      }),
    ]);
    const bucketSummary: BucketQuotaIlmSummary = {
      bucket: 'logs',
      used_bytes: 4096,
      object_count: 320,
      ilm_rules: [],
    };

    render(<BucketMetricsCards selectedBucket="logs" usage={usage} bucketSummary={bucketSummary} />);

    expect(screen.getByText(/^4\.0 KiB$/)).toBeInTheDocument();
    expect(screen.getByText(/^320$/)).toBeInTheDocument();
    expect(screen.queryByText(/^>= /)).not.toBeInTheDocument();
  });

  it('treats zero exact summary values as authoritative rather than falling back to truncated usage', () => {
    const usage = makeUsage([
      makeSpace({
        id: 'empty-now',
        name: 'empty-now',
        logical_bytes: 2048,
        item_count: 1500,
        truncated: true,
      }),
    ]);
    const bucketSummary: BucketQuotaIlmSummary = {
      bucket: 'empty-now',
      used_bytes: 0,
      object_count: 0,
      ilm_rules: [],
    };

    render(
      <BucketMetricsCards selectedBucket="empty-now" usage={usage} bucketSummary={bucketSummary} />,
    );

    expect(screen.getByText(/^0 B$/)).toBeInTheDocument();
    expect(screen.getByText(/^0$/)).toBeInTheDocument();
    expect(screen.queryByText(/^>= /)).not.toBeInTheDocument();
  });

  it('attaches truncation independently per metric when only one field falls back to truncated usage', () => {
    const usage = makeUsage([
      makeSpace({
        id: 'mixed',
        name: 'mixed',
        logical_bytes: 2048,
        item_count: 1500,
        truncated: true,
      }),
    ]);
    const bucketSummary: BucketQuotaIlmSummary = {
      bucket: 'mixed',
      used_bytes: 4096,
      object_count: null,
      ilm_rules: [],
    };

    render(
      <BucketMetricsCards selectedBucket="mixed" usage={usage} bucketSummary={bucketSummary} />,
    );

    expect(screen.getByText(/^4\.0 KiB$/)).toBeInTheDocument();
    expect(screen.getByText(/^>= 1,500$/)).toBeInTheDocument();
  });

  it('preserves missing values without a lower-bound marker when both sources are null', () => {
    const usage = makeUsage([
      makeSpace({
        id: 'unknown',
        name: 'unknown',
        logical_bytes: null,
        item_count: null,
        truncated: true,
      }),
    ]);

    render(<BucketMetricsCards selectedBucket="unknown" usage={usage} bucketSummary={null} />);

    expect(screen.getAllByText(/^-$/).length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByText(/^>= /)).not.toBeInTheDocument();
  });
});
