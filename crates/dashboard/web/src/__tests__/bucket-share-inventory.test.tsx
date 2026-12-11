import type { PropsWithChildren } from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import {
  BucketListPanel,
  type BucketListPanelProps,
} from '@/components/user/buckets/BucketListPanel';
import { ShareListPanel, type ShareListPanelProps } from '@/components/user/files/ShareListPanel';
import * as api from '@/lib/api';
import type { ContainerRecord, ShareInfo, StorageSpaceUsage } from '@/lib/types';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  containerCommand: vi.fn(),
}));

// Count indexed reads of source arrays, not wall-clock time or DOM implementation details.
function counted<T>(items: T[]) {
  let reads = 0;
  const snapshot = new Proxy(items, {
    get(target, key, receiver) {
      if (typeof key === 'string' && /^\d+$/.test(key)) reads++;
      return Reflect.get(target, key, receiver);
    },
  });
  return { snapshot, reads: () => reads };
}

function container(
  kind: ContainerRecord['kind'],
  name: string,
  overrides: Partial<ContainerRecord> = {},
): ContainerRecord {
  return { kind, name, revision: name, can_delete: true, ...overrides };
}

function space(
  kind: StorageSpaceUsage['kind'],
  name: string,
  overrides: Partial<StorageSpaceUsage> = {},
): StorageSpaceUsage {
  return {
    kind,
    name,
    id: name,
    dataset: null,
    logical_bytes: 1,
    stored_bytes: null,
    item_count: null,
    truncated: false,
    read_only: false,
    owner: null,
    updated_at_ms: null,
    ...overrides,
  };
}

function Providers({ children }: PropsWithChildren) {
  return (
    <TooltipProvider>
      <NotificationProvider>{children}</NotificationProvider>
    </TooltipProvider>
  );
}

function row(name: string) {
  const element = screen.getByRole('button', { name }).closest('tr');
  if (!element) throw new Error(`No table row for ${name}`);
  return within(element);
}

function nameAt(prefix: string, i: number) {
  return `${prefix}${String(i + 1).padStart(2, '0')}`;
}

const inventorySize = 2048;

describe('snapshot-indexed bucket and share row metadata', () => {
  it('indexes bucket metadata once, preserves kind/name and first-match semantics, and replaces snapshots', async () => {
    const user = userEvent.setup();
    const buckets = counted(Array.from({ length: 60 }, (_, i) => nameAt('bucket-', i)));
    const containers = counted([
      ...Array.from({ length: inventorySize }, (_, i) => container('bucket', `other-${i}`)),
      container('share', 'bucket-01', { can_delete: false }),
      container('bucket', 'bucket-01'),
      container('bucket', 'bucket-01', { can_delete: false, revision: 'duplicate' }),
      container('bucket', 'bucket-02', { can_delete: false }),
    ]);
    const spaces = counted([
      ...Array.from({ length: inventorySize }, (_, i) => space('bucket', `other-${i}`)),
      space('share', 'bucket-01', { logical_bytes: 999 }),
      space('bucket', 'bucket-01', { logical_bytes: 12, item_count: 0, truncated: true }),
      space('bucket', 'bucket-01', { logical_bytes: 999, item_count: 99 }),
      space('bucket', 'bucket-02', { logical_bytes: 0 }),
      space('bucket', 'bucket-60', { logical_bytes: 60, item_count: 6 }),
    ]);
    const props: BucketListPanelProps = {
      buckets: buckets.snapshot,
      containers: containers.snapshot,
      usage: { spaces: spaces.snapshot, summary: null },
      canCreateBucket: true,
      s3Endpoint: null,
      loadingBuckets: false,
      bucketsError: null,
      bucketsUpdatedAt: null,
      usageError: null,
      csrfToken: 'csrf',
      locale: 'en',
      onSelectBucket: vi.fn(),
      onMountBucket: vi.fn(),
      onRefresh: vi.fn().mockResolvedValue(undefined),
    };
    const { rerender } = render(<BucketListPanel {...props} />, { wrapper: Providers });
    const assertIndexedOnce = () => {
      expect(containers.reads()).toBe(containers.snapshot.length);
      expect(spaces.reads()).toBe(spaces.snapshot.length);
    };
    assertIndexedOnce();

    expect(row('bucket-01').getAllByRole('cell')[1]).toHaveTextContent('>= 12 B');
    expect(row('bucket-01').getAllByRole('cell')[2]).toHaveTextContent('0');
    expect(row('bucket-01').getByRole('button', { name: 'More actions: bucket-01' })).toBeEnabled();
    expect(row('bucket-02').getAllByRole('cell')[1]).toHaveTextContent('0 B');
    expect(row('bucket-02').getAllByRole('cell')[2]).toHaveTextContent('-');
    expect(row('bucket-02').queryByRole('button', { name: 'More actions: bucket-02' })).toBeNull();
    expect(row('bucket-03').getAllByRole('cell')[1]).toHaveTextContent('-');

    const pagination = screen.getByRole('navigation', { name: 'Buckets pagination' });
    await user.click(within(pagination).getByRole('button', { name: 'Next page' }));
    expect(row('bucket-11').getAllByRole('cell')[1]).toHaveTextContent('-');
    assertIndexedOnce();

    await user.click(within(pagination).getByRole('combobox'));
    await user.click(await screen.findByRole('option', { name: '50' }));
    expect(screen.getAllByRole('row')).toHaveLength(51);
    await user.click(within(pagination).getByRole('button', { name: 'Next page' }));
    expect(row('bucket-60').getAllByRole('cell')[1]).toHaveTextContent('60 B');
    expect(row('bucket-60').getAllByRole('cell')[2]).toHaveTextContent('6');
    assertIndexedOnce();

    const beforeFilter = buckets.reads();
    fireEvent.change(screen.getByLabelText('Filter buckets'), {
      target: { value: '  BUCKET-60  ' },
    });
    expect(screen.getAllByRole('row')).toHaveLength(2);
    expect(buckets.reads() - beforeFilter).toBe(buckets.snapshot.length);
    const afterFilter = buckets.reads();
    rerender(<BucketListPanel {...props} bucketsUpdatedAt={123} />);
    expect(buckets.reads()).toBe(afterFilter);
    assertIndexedOnce();

    // Independent usage/container refreshes invalidate just the corresponding index.
    const replacement = counted([container('bucket', 'bucket-60', { revision: 'fresh' })]);
    rerender(<BucketListPanel {...props} containers={replacement.snapshot} />);
    expect(replacement.reads()).toBe(1);
    expect(row('bucket-60').getAllByRole('cell')[1]).toHaveTextContent('60 B');
    assertIndexedOnce();

    const refreshed = { ...props, containers: replacement.snapshot, usage: null };
    rerender(<BucketListPanel {...refreshed} />);
    expect(row('bucket-60').getAllByRole('cell')[1]).toHaveTextContent('-');
    expect(row('bucket-60').getAllByRole('cell')[2]).toHaveTextContent('-');

    vi.mocked(api.containerCommand).mockResolvedValue({ ok: true });
    await user.click(row('bucket-60').getByRole('button', { name: 'More actions: bucket-60' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete bucket bucket-60' }));
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }),
    );
    await waitFor(() =>
      expect(api.containerCommand).toHaveBeenCalledWith(
        { operation: 'delete', kind: 'bucket', name: 'bucket-60', revision: 'fresh' },
        'csrf',
      ),
    );
    expect(replacement.reads()).toBe(1);
    expect(buckets.reads()).toBe(afterFilter);
    assertIndexedOnce();
  });

  it('indexes share metadata across ID and name, preserves order and kind isolation, and refilters new snapshots', async () => {
    const user = userEvent.setup();
    const shares = counted<ShareInfo>(
      Array.from({ length: 12 }, (_, i) => ({
        name: nameAt('Share ', i),
        id: nameAt('share-', i),
        host: nameAt('node-', i),
        port: 2049,
        read_only: false,
      })),
    );
    const containers = counted([
      ...Array.from({ length: inventorySize }, (_, i) => container('share', `unrelated-${i}`)),
      container('bucket', 'Share 01', { id: 'share-01', can_delete: false }),
      container('share', 'original-one', { id: 'share-01' }),
      container('share', 'Share 01', { can_delete: false }),
      container('share', 'Share 02', { revision: 'name-match' }),
      container('share', 'original-two', { id: 'share-02', can_delete: false }),
      container('share', 'share-03', { id: 'Share 03' }), // ID and name namespaces must not cross.
    ]);
    const spaces = counted([
      ...Array.from({ length: inventorySize }, (_, i) => space('share', `unrelated-${i}`)),
      space('bucket', 'Share 01', { id: 'share-01', logical_bytes: 999 }),
      space('share', 'original-one', { id: 'share-01', logical_bytes: 11, truncated: true }),
      space('share', 'Share 01', { logical_bytes: 999 }),
      space('share', 'Share 02', { logical_bytes: 0 }),
      space('share', 'original-two', { id: 'share-02', logical_bytes: 999 }),
      space('share', 'share-03', { id: 'Share 03', logical_bytes: 999 }),
      space('registry', 'Share 03', { id: 'share-03', logical_bytes: 999 }),
      space('share', 'Share 04', { logical_bytes: null }),
      space('share', 'Share 04', { logical_bytes: 999 }),
      space('share', 'Share 12', { logical_bytes: 12 }),
    ]);
    const props: ShareListPanelProps = {
      shares: shares.snapshot,
      containers: containers.snapshot,
      usage: { spaces: spaces.snapshot, summary: null },
      canCreateShare: true,
      loadingShares: false,
      sharesError: null,
      sharesUpdatedAt: null,
      usageError: null,
      csrfToken: 'csrf',
      locale: 'en',
      onSelectShareId: vi.fn(),
      onRefresh: vi.fn().mockResolvedValue(undefined),
    };
    const { rerender } = render(<ShareListPanel {...props} />, { wrapper: Providers });
    const assertIndexedOnce = () => {
      expect(containers.reads()).toBe(containers.snapshot.length);
      expect(spaces.reads()).toBe(spaces.snapshot.length);
    };
    assertIndexedOnce();
    expect(row('Share 01').getAllByRole('cell')[3]).toHaveTextContent('>= 11 B');
    expect(row('Share 01').getByRole('button', { name: 'Delete share Share 01' })).toBeEnabled();
    expect(row('Share 02').getAllByRole('cell')[3]).toHaveTextContent('0 B');
    expect(row('Share 02').getByRole('button', { name: 'Delete share Share 02' })).toBeEnabled();
    expect(row('Share 03').getAllByRole('cell')[3]).toHaveTextContent('-');
    expect(row('Share 03').queryByRole('button', { name: 'Delete share Share 03' })).toBeNull();
    expect(row('Share 04').getAllByRole('cell')[3]).toHaveTextContent('-');

    vi.mocked(api.containerCommand).mockResolvedValue({ ok: true });
    await user.click(row('Share 02').getByRole('button', { name: 'Delete share Share 02' }));
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }),
    );
    await waitFor(() =>
      expect(api.containerCommand).toHaveBeenCalledWith(
        { operation: 'delete', kind: 'share', name: 'Share 02', revision: 'name-match' },
        'csrf',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    assertIndexedOnce();

    await user.click(
      within(screen.getByRole('navigation', { name: 'File shares pagination' })).getByRole(
        'button',
        { name: 'Next page' },
      ),
    );
    expect(row('Share 12').getAllByRole('cell')[3]).toHaveTextContent('12 B');
    const beforeFilter = shares.reads();
    fireEvent.change(screen.getByLabelText('Filter file shares'), {
      target: { value: '  NODE-12  ' },
    });
    expect(screen.getAllByRole('row')).toHaveLength(2);
    expect(shares.reads() - beforeFilter).toBe(shares.snapshot.length);
    const afterFilter = shares.reads();
    rerender(<ShareListPanel {...props} sharesUpdatedAt={123} />);
    expect(shares.reads()).toBe(afterFilter);
    assertIndexedOnce();

    const freshShares = counted<ShareInfo>([
      { id: 'fresh-id', name: 'Fresh name', host: 'node-12', port: 2049, read_only: false },
      { id: 'different', name: 'Other', host: 'node-13', port: 2049, read_only: false },
    ]);
    const freshSpaces = counted([space('share', 'Fresh name', { logical_bytes: 42 })]);
    rerender(
      <ShareListPanel
        {...props}
        shares={freshShares.snapshot}
        containers={[]}
        usage={{ spaces: freshSpaces.snapshot, summary: null }}
      />,
    );
    expect(row('Fresh name').getAllByRole('cell')[3]).toHaveTextContent('42 B');
    expect(row('Fresh name').queryByRole('button', { name: 'Delete share Fresh name' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Share 12' })).not.toBeInTheDocument();
    expect(freshShares.reads()).toBe(2);
    expect(freshSpaces.reads()).toBe(1);
    assertIndexedOnce();
  });
});
