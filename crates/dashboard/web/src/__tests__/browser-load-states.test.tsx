import { act, fireEvent, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { PropsWithChildren } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type {
  FileListResponse,
  TableOverviewView,
  UploadSession,
  UserCatalogResponse,
} from '@/lib/types';
import { BucketsView } from '@/views/user/BucketsView';
import { FilesView } from '@/views/user/FilesView';
import { UserTablesView } from '@/views/user/UserTablesView';
import { useBucketsView } from '@/views/user/useBucketsView';
import { SAMPLE_TABLE } from './fixtures';

const toast = vi.hoisted(() => vi.fn());
vi.mock('@/components/shared/notifications', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/components/shared/notifications')>()),
  useToast: () => ({ toast }),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    containerCommand: vi.fn(),
    deleteUserTableItem: vi.fn(),
    getBucketQuotaIlmSummary: vi.fn(),
    getCatalog: vi.fn(),
    getShares: vi.fn(),
    getUserEndpoints: vi.fn(),
    getUserTables: vi.fn(),
    getUserUsage: vi.fn(),
    listFiles: vi.fn(),
    listUserBranches: vi.fn(),
    queryUserTableItems: vi.fn(),
    uploadCommand: vi.fn(),
  };
});

function Providers({ children }: PropsWithChildren) {
  return (
    <TooltipProvider>
      <NotificationProvider>{children}</NotificationProvider>
    </TooltipProvider>
  );
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const SAMPLE_SESSION: UploadSession = {
  id: 'sess-1',
  path: 'archive.tar',
  status: 'active',
  part_bytes: 1024,
  expires_at: 1_900_000_000,
  source: {
    name: 'archive.tar',
    size: 4096,
    modified: 1_700_000_000_000,
    fingerprint: 'fp-1',
    content_type: 'application/x-tar',
  },
};

const SECOND_TABLE: TableOverviewView = {
  ...SAMPLE_TABLE,
  name: 'events',
  table_id: 2,
};

describe('Browser load, error, stale, and empty states (#1351)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserUsage).mockResolvedValue({
      summary: {
        total_logical_bytes: 0,
        total_stored_bytes: 0,
        total_items: 0,
        bucket_logical_bytes: 0,
        share_logical_bytes: 0,
        registry_logical_bytes: 0,
        bucket_count: 1,
        share_count: 1,
        registry_count: 0,
        truncated: false,
        captured_at_ms: 1_700_000_000_000,
      },
      spaces: [],
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({
      bucket: 'photos',
      soft_bytes: null,
      hard_bytes: null,
    });
    vi.mocked(api.listUserBranches).mockResolvedValue([]);
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'http://localhost:8000' });
    vi.mocked(api.getShares).mockResolvedValue({
      shares: [{ id: 'share-1', name: 'shared-docs', host: 'localhost', port: 2049, read_only: false }],
      dav_endpoint: null,
    });
    vi.mocked(api.getUserTables).mockResolvedValue({
      tables: [SAMPLE_TABLE, SECOND_TABLE],
      can_create: false,
    });
  });

  describe('BucketsView / ObjectBrowserPanel', () => {
    it('keeps object load failures visible inline without toasting and only shows empty after a zero-row success', async () => {
      let objectLoads = 0;
      vi.mocked(api.getCatalog).mockImplementation(async (params) => {
        if (!params?.bucket) {
          return { buckets: ['photos'], endpoint: null };
        }
        objectLoads += 1;
        if (objectLoads === 1) {
          throw new api.ApiError(403, 'list objects denied');
        }
        return { objects: [], prefixes: [], resumable: false };
      });

      render(
        <BucketsView
          csrfToken="csrf-user"
          locale="en"
          selectedBucket="photos"
          onSelectBucket={vi.fn()}
        />,
        { wrapper: Providers },
      );

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent('Could not load Objects');
      expect(alert).toHaveTextContent('HTTP 403');
      expect(screen.queryByText('No objects in this prefix.')).not.toBeInTheDocument();
      expect(toast).not.toHaveBeenCalled();

      fireEvent.click(screen.getByRole('button', { name: 'Try again' }));

      await waitFor(() => {
        expect(screen.getByText('No objects in this prefix.')).toBeInTheDocument();
      });
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });

    it('preserves stale objects with an inline StaleNotice when a refresh fails and clears on retry', async () => {
      let objectLoads = 0;
      vi.mocked(api.getCatalog).mockImplementation(async (params) => {
        if (!params?.bucket) {
          return { buckets: ['photos'], endpoint: null };
        }
        objectLoads += 1;
        if (objectLoads === 2) {
          throw new api.ApiError(503, 'backend busy');
        }
        return {
          objects: [{ key: 'report.csv', size: 128, modified_unix_seconds: 1_700_000_000 }],
          prefixes: [],
          resumable: false,
        };
      });

      render(
        <BucketsView
          csrfToken="csrf-user"
          locale="en"
          selectedBucket="photos"
          onSelectBucket={vi.fn()}
        />,
        { wrapper: Providers },
      );

      expect(await screen.findByText('report.csv')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));

      const staleText = await screen.findByText(/Objects could not be refreshed\./);
      expect(staleText.closest('[role="status"]')).not.toBeNull();
      expect(screen.getByText('report.csv')).toBeInTheDocument();
      expect(toast).not.toHaveBeenCalled();

      fireEvent.click(screen.getByRole('button', { name: 'Try again' }));

      await waitFor(() => {
        expect(screen.queryByText(/Objects could not be refreshed\./)).not.toBeInTheDocument();
      });
      expect(screen.getByText('report.csv')).toBeInTheDocument();
    });

    it('surfaces pending-upload list failures inline on initial load and preserves stale sessions on refresh failure', async () => {
      let uploadLoads = 0;
      vi.mocked(api.getCatalog).mockImplementation(async (params) => {
        if (!params?.bucket) {
          return { buckets: ['photos'], endpoint: null };
        }
        return { objects: [], prefixes: [], resumable: true };
      });
      vi.mocked(api.uploadCommand).mockImplementation(async () => {
        uploadLoads += 1;
        if (uploadLoads === 1) {
          throw new api.ApiError(500, 'upload catalog down');
        }
        if (uploadLoads === 2) {
          return { sessions: [SAMPLE_SESSION] } as never;
        }
        if (uploadLoads === 3) {
          throw new api.ApiError(502, 'upload list timeout');
        }
        return { sessions: [] } as never;
      });

      render(
        <BucketsView
          csrfToken="csrf-user"
          locale="en"
          selectedBucket="photos"
          onSelectBucket={vi.fn()}
        />,
        { wrapper: Providers },
      );

      const initialText = await screen.findByText(/Unfinished Uploads is unavailable\./);
      expect(initialText.closest('[role="status"]')).not.toBeNull();
      expect(screen.getByText('No objects in this prefix.')).toBeInTheDocument();

      // Retry recovers and renders the pending upload session.
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
      expect(await screen.findByText('archive.tar')).toBeInTheDocument();
      expect(screen.queryByText(/Unfinished Uploads is unavailable\./)).not.toBeInTheDocument();

      // Next refresh fails upload listing: stale session remains visible with StaleNotice.
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      const staleText = await screen.findByText(/Unfinished Uploads could not be refreshed\./);
      expect(staleText.closest('[role="status"]')).not.toBeNull();
      expect(screen.getByText('archive.tar')).toBeInTheDocument();

      // Subsequent retry succeeds with zero sessions: notice and card both clear.
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
      await waitFor(() => {
        expect(
          screen.queryByText(/Unfinished Uploads could not be refreshed\./),
        ).not.toBeInTheDocument();
        expect(screen.queryByText('archive.tar')).not.toBeInTheDocument();
      });
    });

    it.each(['bucket change', 'superseding refresh'])(
      'does not start pending uploads when a retired resumable catalog resolves (%s)',
      async (retirement) => {
        const retiredCatalog = deferred<UserCatalogResponse>();
        const currentCatalog: UserCatalogResponse = {
          objects: [{ key: 'current.txt', size: 64, modified_unix_seconds: 1_700_000_000 }],
          prefixes: [],
          resumable: true,
        };
        let objectLoads = 0;
        let retiredSignal: AbortSignal | undefined;
        let currentSignal: AbortSignal | undefined;
        vi.mocked(api.getCatalog).mockImplementation(async (params, options) => {
          if (!params?.bucket) return { buckets: ['alpha', 'beta'], endpoint: null };
          objectLoads += 1;
          if (objectLoads === 1) {
            retiredSignal = options?.signal;
            return retiredCatalog.promise;
          }
          currentSignal = options?.signal;
          return currentCatalog;
        });
        vi.mocked(api.uploadCommand).mockResolvedValue({ sessions: [SAMPLE_SESSION] } as never);

        const { result, rerender } = renderHook(
          ({ bucket }) => useBucketsView({ csrfToken: 'csrf-user', selectedBucket: bucket }),
          { initialProps: { bucket: 'alpha' }, wrapper: Providers },
        );
        await waitFor(() => expect(objectLoads).toBe(1));
        expect(retiredSignal).toBeInstanceOf(AbortSignal);
        expect(retiredSignal?.aborted).toBe(false);

        const nextBucket = retirement === 'bucket change' ? 'beta' : 'alpha';
        if (retirement === 'bucket change') {
          rerender({ bucket: nextBucket });
        } else {
          await act(async () => {
            await result.current.loadObjects();
          });
        }

        await waitFor(() => expect(result.current.pendingUploadsResource.data?.sessions).toEqual([SAMPLE_SESSION]));
        expect(result.current.catalogPage).toEqual(currentCatalog);
        expect(retiredSignal?.aborted).toBe(true);
        expect(currentSignal).toBeInstanceOf(AbortSignal);
        expect(currentSignal).not.toBe(retiredSignal);
        expect(currentSignal?.aborted).toBe(false);
        expect(api.uploadCommand).toHaveBeenCalledExactlyOnceWith(
          { csrf: 'csrf-user', kind: 'objects', share: nextBucket, path: '' },
          'list',
          { after: null },
          { signal: expect.any(AbortSignal) },
        );

        // The mock deliberately ignores cancellation and returns a successful
        // resumable catalog anyway; it must not trigger a second list request.
        await act(async () => {
          retiredCatalog.resolve({ objects: [], prefixes: [], resumable: true });
        });
        expect(api.uploadCommand).toHaveBeenCalledTimes(1);
        expect(result.current.catalogPage).toEqual(currentCatalog);
        expect(result.current.pendingUploadsResource.data?.sessions).toEqual([SAMPLE_SESSION]);
      },
    );

    it('drops stale object failure responses after switching buckets', async () => {
      const slowBucketA = deferred<UserCatalogResponse>();
      vi.mocked(api.getCatalog).mockImplementation(async (params) => {
        if (!params?.bucket) {
          return { buckets: ['alpha', 'beta'], endpoint: null };
        }
        if (params.bucket === 'alpha') {
          return slowBucketA.promise;
        }
        return {
          objects: [{ key: 'beta-file.txt', size: 64, modified_unix_seconds: 1_700_000_000 }],
          prefixes: [],
          resumable: false,
        };
      });

      const { rerender } = render(
        <BucketsView
          csrfToken="csrf-user"
          locale="en"
          selectedBucket="alpha"
          onSelectBucket={vi.fn()}
        />,
        { wrapper: Providers },
      );

      rerender(
        <BucketsView
          csrfToken="csrf-user"
          locale="en"
          selectedBucket="beta"
          onSelectBucket={vi.fn()}
        />,
      );

      expect(await screen.findByText('beta-file.txt')).toBeInTheDocument();

      slowBucketA.reject(new api.ApiError(500, 'alpha failed late'));
      await waitFor(() => {
        expect(screen.getByText('beta-file.txt')).toBeInTheDocument();
      });
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(screen.queryByRole('status')).not.toBeInTheDocument();
    });
  });

  describe('FilesView / ShareDirectoryPanel', () => {
    it('keeps directory errors visible inline, preserves stale entries on refresh failure, and shows empty only on success', async () => {
      vi.mocked(api.listFiles)
        .mockRejectedValueOnce(new api.ApiError(500, 'dir read failed'))
        .mockResolvedValueOnce({ entries: [] })
        .mockResolvedValueOnce({
          entries: [
            {
              name: 'notes.txt',
              kind: 'file',
              size: 42,
              mode: 0o644,
              uid: 1000,
              gid: 1000,
              modified_unix_seconds: 1_700_000_000,
            },
          ],
        })
        .mockRejectedValueOnce(new api.ApiError(503, 'dir refresh timeout'));

      render(
        <FilesView
          csrfToken="csrf-user"
          locale="en"
          selectedShareId="share-1"
          onSelectShareId={vi.fn()}
        />,
        { wrapper: Providers },
      );

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent('Could not load Files');
      expect(screen.queryByText('This directory is empty.')).not.toBeInTheDocument();
      expect(toast).not.toHaveBeenCalled();

      // Retry returns a successful zero-row directory.
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
      expect(await screen.findByText('This directory is empty.')).toBeInTheDocument();
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();

      // Refresh loads a file entry, then next refresh fails -> stale entry + StaleNotice.
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      expect(await screen.findByText('notes.txt')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      const staleFilesText = await screen.findByText(/Files could not be refreshed\./);
      expect(staleFilesText.closest('[role="status"]')).not.toBeNull();
      expect(screen.getByText('notes.txt')).toBeInTheDocument();
      expect(toast).not.toHaveBeenCalled();
    });

    it('drops stale directory failure responses after navigating to another path', async () => {
      const slowRoot = deferred<FileListResponse>();
      vi.mocked(api.listFiles).mockImplementation(async (params) => {
        if (!params.path) return slowRoot.promise;
        return {
          entries: [
            {
              name: 'inside.txt',
              kind: 'file',
              size: 12,
              mode: 0o644,
              uid: 0,
              gid: 0,
              modified_unix_seconds: 1_700_000_000,
            },
          ],
        };
      });

      render(
        <FilesView
          csrfToken="csrf-user"
          locale="en"
          selectedShareId="share-1"
          onSelectShareId={vi.fn()}
        />,
        { wrapper: Providers },
      );

      const pathInput = screen.getByLabelText('Directory path');
      fireEvent.change(pathInput, { target: { value: 'docs' } });
      fireEvent.submit(pathInput.closest('form')!);

      expect(await screen.findByText('inside.txt')).toBeInTheDocument();

      slowRoot.reject(new api.ApiError(500, 'stale root error'));
      await waitFor(() => {
        expect(screen.getByText('inside.txt')).toBeInTheDocument();
      });
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(screen.queryByRole('status')).not.toBeInTheDocument();
    });
  });

  describe('UserTablesView / TableItemsPanel', () => {
    it('surfaces 404 and 500 item load errors inline without toasting, preserves stale items on refresh failure, and shows empty only on success', async () => {
      vi.mocked(api.queryUserTableItems)
        .mockRejectedValueOnce(new api.ApiError(404, 'table partition missing'))
        .mockResolvedValueOnce({ items: [] })
        .mockResolvedValueOnce({ items: [{ pk: 'order#1', sk: 'v1', total: 99 }] })
        .mockRejectedValueOnce(new api.ApiError(500, 'scan failed'));

      render(
        <UserTablesView
          csrfToken="csrf-user"
          locale="en"
          selectedTableName={SAMPLE_TABLE.name}
          onSelectTableName={vi.fn()}
        />,
        { wrapper: Providers },
      );

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent('Could not load Items');
      expect(alert).toHaveTextContent('HTTP 404');
      expect(screen.queryByText('No items returned.')).not.toBeInTheDocument();
      expect(toast).not.toHaveBeenCalled();

      // Retry succeeds with zero rows -> ordinary empty state.
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
      expect(await screen.findByText('No items returned.')).toBeInTheDocument();
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();

      // Run loads an item, then Refresh fails -> stale item remains visible with StaleNotice.
      fireEvent.click(screen.getByRole('button', { name: 'Run' }));
      expect(await screen.findByText('order#1 / v1')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      const staleItemsText = await screen.findByText(/Items could not be refreshed\./);
      expect(staleItemsText.closest('[role="status"]')).not.toBeNull();
      expect(screen.getByText('order#1 / v1')).toBeInTheDocument();
      expect(toast).not.toHaveBeenCalled();
    });

    it.each([
      { label: 'partition key', mode: 'query', pk: 'order#2', sk: 'v1' },
      { label: 'sort key', mode: 'query', pk: 'order#1', sk: 'v2' },
      { label: 'mode', mode: 'get', pk: 'order#1', sk: 'v1' },
    ] as const)(
      'clears previous rows and actions when a different submitted $label fails, and retries that request',
      async ({ mode, pk, sk }) => {
        const user = userEvent.setup();
        const failure = deferred<{ items: Record<string, unknown>[] }>();
        vi.mocked(api.queryUserTableItems)
          .mockResolvedValueOnce({ items: [] })
          .mockResolvedValueOnce({ items: [{ pk: 'order#1', sk: 'v1' }] })
          .mockReturnValueOnce(failure.promise)
          .mockResolvedValueOnce({ items: [{ pk, sk, result: 'retry recovered' }] });

        render(
          <UserTablesView
            csrfToken="csrf-user"
            locale="en"
            selectedTableName={SAMPLE_TABLE.name}
            onSelectTableName={vi.fn()}
          />,
          { wrapper: Providers },
        );
        expect(await screen.findByText('No items returned.')).toBeInTheDocument();
        await user.click(screen.getByRole('combobox', { name: 'Item query mode' }));
        await user.click(await screen.findByRole('option', { name: 'Query' }));
        fireEvent.change(screen.getByPlaceholderText('pk value'), { target: { value: ' order#1 ' } });
        fireEvent.change(screen.getByPlaceholderText('sk (optional)'), { target: { value: ' v1 ' } });
        fireEvent.click(screen.getByRole('button', { name: 'Run' }));
        expect(await screen.findByText('order#1 / v1')).toBeInTheDocument();
        expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
          SAMPLE_TABLE.name,
          { mode: 'query', pk: 'order#1', sk: 'v1', limit: 100 },
          'csrf-user',
          undefined,
        );
        expect(screen.getByRole('button', { name: 'Edit item' })).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Delete item' })).toBeInTheDocument();

        if (mode === 'get') {
          await user.click(screen.getByRole('combobox', { name: 'Item query mode' }));
          await user.click(await screen.findByRole('option', { name: 'GetItem' }));
        }
        fireEvent.change(screen.getByPlaceholderText('pk value'), { target: { value: pk } });
        fireEvent.change(screen.getByPlaceholderText('sk (optional)'), { target: { value: sk } });
        fireEvent.click(screen.getByRole('button', { name: 'Run' }));
        await waitFor(() => expect(api.queryUserTableItems).toHaveBeenCalledTimes(3));
        expect(screen.queryByText('order#1 / v1')).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Edit item' })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Delete item' })).not.toBeInTheDocument();

        await act(async () => failure.reject(new api.ApiError(500, 'different query failed')));
        expect(await screen.findByRole('alert')).toHaveTextContent('Could not load Items');
        expect(screen.queryByText(/Items could not be refreshed\./)).not.toBeInTheDocument();
        expect(screen.queryByText('No items returned.')).not.toBeInTheDocument();
        expect(screen.queryByText('order#1 / v1')).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Edit item' })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Delete item' })).not.toBeInTheDocument();
        expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
          SAMPLE_TABLE.name,
          { mode, pk, sk, limit: 100 },
          'csrf-user',
          undefined,
        );

        // Changing the draft must not change the identity of the failed request.
        await user.click(screen.getByRole('combobox', { name: 'Item query mode' }));
        await user.click(await screen.findByRole('option', { name: 'Scan' }));
        expect(api.queryUserTableItems).toHaveBeenCalledTimes(3);
        fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
        expect(await screen.findByText(`${pk} / ${sk}`)).toBeInTheDocument();
        expect(api.queryUserTableItems).toHaveBeenCalledTimes(4);
        expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
          SAMPLE_TABLE.name,
          { mode, pk, sk, limit: 100 },
          'csrf-user',
          undefined,
        );
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      },
    );

    it('keeps rows on a normalized same-query refresh failure and refreshes the submitted query despite draft edits', async () => {
      const user = userEvent.setup();
      const query = { mode: 'query', pk: 'order#1', sk: 'v1', limit: 100 };
      vi.mocked(api.queryUserTableItems)
        .mockResolvedValueOnce({ items: [] })
        .mockResolvedValueOnce({ items: [{ pk: 'order#1', sk: 'v1' }] })
        .mockRejectedValueOnce(new api.ApiError(503, 'refresh failed'))
        .mockResolvedValueOnce({ items: [{ pk: 'order#1', sk: 'v1', result: 'refreshed' }] })
        .mockRejectedValueOnce(new api.ApiError(500, 'header refresh failed'));

      render(
        <UserTablesView
          csrfToken="csrf-user"
          locale="en"
          selectedTableName={SAMPLE_TABLE.name}
          onSelectTableName={vi.fn()}
        />,
        { wrapper: Providers },
      );
      expect(await screen.findByText('No items returned.')).toBeInTheDocument();
      await user.click(screen.getByRole('combobox', { name: 'Item query mode' }));
      await user.click(await screen.findByRole('option', { name: 'Query' }));
      const pkInput = screen.getByPlaceholderText('pk value');
      const skInput = screen.getByPlaceholderText('sk (optional)');
      fireEvent.change(pkInput, { target: { value: 'order#1' } });
      fireEvent.change(skInput, { target: { value: 'v1' } });
      fireEvent.click(screen.getByRole('button', { name: 'Run' }));
      expect(await screen.findByText('order#1 / v1')).toBeInTheDocument();

      // Whitespace-only edits normalize to the same query and retain its data.
      fireEvent.change(pkInput, { target: { value: ' order#1 ' } });
      fireEvent.change(skInput, { target: { value: ' v1 ' } });
      fireEvent.click(screen.getByRole('button', { name: 'Run' }));
      expect(await screen.findByText(/Items could not be refreshed\./)).toBeInTheDocument();
      expect(screen.getByText('order#1 / v1')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Edit item' })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Delete item' })).toBeInTheDocument();
      expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
        SAMPLE_TABLE.name,
        query,
        'csrf-user',
        undefined,
      );

      fireEvent.change(pkInput, { target: { value: 'other' } });
      fireEvent.change(skInput, { target: { value: 'draft' } });
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
      expect(await screen.findByText(/"result":"refreshed"/)).toBeInTheDocument();
      expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
        SAMPLE_TABLE.name,
        query,
        'csrf-user',
        undefined,
      );
      expect(screen.queryByText(/Items could not be refreshed\./)).not.toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      expect(await screen.findByText(/Items could not be refreshed\./)).toBeInTheDocument();
      expect(screen.getByText(/"result":"refreshed"/)).toBeInTheDocument();
      expect(api.queryUserTableItems).toHaveBeenCalledTimes(5);
      expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
        SAMPLE_TABLE.name,
        query,
        'csrf-user',
        undefined,
      );
    });

    it('reloads the current submitted query when a deferred delete succeeds after the query changes', async () => {
      const user = userEvent.setup();
      const deletion = deferred<{ ok: boolean }>();
      const item = { pk: 'order#1', sk: 'v1' };
      const query = { mode: 'query', ...item, limit: 100 };
      vi.mocked(api.deleteUserTableItem).mockReturnValueOnce(deletion.promise);
      vi.mocked(api.queryUserTableItems)
        .mockReset()
        .mockResolvedValueOnce({ items: [item] })
        .mockResolvedValueOnce({ items: [{ ...item, result: 'before deletion' }] })
        .mockResolvedValueOnce({ items: [] });

      render(
        <UserTablesView
          csrfToken="csrf-user"
          locale="en"
          selectedTableName={SAMPLE_TABLE.name}
          onSelectTableName={vi.fn()}
        />,
        { wrapper: Providers },
      );

      expect(await screen.findByText('order#1 / v1')).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Delete item' }));
      const confirmation = await screen.findByRole('alertdialog');
      await user.click(within(confirmation).getByRole('button', { name: 'Delete' }));
      expect(api.deleteUserTableItem).toHaveBeenCalledExactlyOnceWith(
        SAMPLE_TABLE.name,
        item,
        'csrf-user',
        undefined,
      );
      expect(toast).not.toHaveBeenCalled();

      // The second submitted query settles while the item still exists.
      await user.click(screen.getByRole('combobox', { name: 'Item query mode' }));
      await user.click(await screen.findByRole('option', { name: 'Query' }));
      const pkInput = screen.getByPlaceholderText('pk value');
      fireEvent.change(pkInput, { target: { value: item.pk } });
      fireEvent.change(screen.getByPlaceholderText('sk (optional)'), { target: { value: item.sk } });
      fireEvent.click(screen.getByRole('button', { name: 'Run' }));
      expect(await screen.findByText(/"result":"before deletion"/)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Delete item' })).toBeInTheDocument();
      expect(api.queryUserTableItems).toHaveBeenCalledTimes(2);
      expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
        SAMPLE_TABLE.name, query, 'csrf-user', undefined,
      );

      // Invalidation must reload the submitted query, not the old scan or the draft.
      fireEvent.change(pkInput, { target: { value: 'unsubmitted' } });
      await act(async () => deletion.resolve({ ok: true }));
      expect(toast).toHaveBeenCalledExactlyOnceWith('Item deleted.', 'success');
      expect(await screen.findByText('No items returned.')).toBeInTheDocument();
      expect(api.queryUserTableItems).toHaveBeenCalledTimes(3);
      expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
        SAMPLE_TABLE.name, query, 'csrf-user', undefined,
      );
      expect(pkInput).toHaveValue('unsubmitted');
      expect(screen.queryByText('order#1 / v1')).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Edit item' })).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Delete item' })).not.toBeInTheDocument();
    });

    it('does not reload another table when a deferred delete succeeds after navigation', async () => {
      const user = userEvent.setup();
      const deletion = deferred<{ ok: boolean }>();
      vi.mocked(api.deleteUserTableItem).mockReturnValueOnce(deletion.promise);
      vi.mocked(api.queryUserTableItems)
        .mockReset()
        .mockResolvedValueOnce({ items: [{ pk: 'order#1', sk: 'v1' }] })
        .mockResolvedValueOnce({ items: [{ pk: 'evt#1', sk: '2026' }] });

      const { rerender } = render(
        <UserTablesView
          csrfToken="csrf-user"
          locale="en"
          selectedTableName={SAMPLE_TABLE.name}
          onSelectTableName={vi.fn()}
        />,
        { wrapper: Providers },
      );

      expect(await screen.findByText('order#1 / v1')).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Delete item' }));
      const confirmation = await screen.findByRole('alertdialog');
      await user.click(within(confirmation).getByRole('button', { name: 'Delete' }));
      expect(api.deleteUserTableItem).toHaveBeenCalledTimes(1);
      expect(toast).not.toHaveBeenCalled();

      rerender(
        <UserTablesView
          csrfToken="csrf-user"
          locale="en"
          selectedTableName={SECOND_TABLE.name}
          onSelectTableName={vi.fn()}
        />,
      );
      expect(await screen.findByText('evt#1 / 2026')).toBeInTheDocument();
      expect(api.queryUserTableItems).toHaveBeenCalledTimes(2);
      expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
        SECOND_TABLE.name, { mode: 'scan', limit: 100 }, 'csrf-user', undefined,
      );

      await act(async () => deletion.resolve({ ok: true }));
      expect(toast).toHaveBeenCalledExactlyOnceWith('Item deleted.', 'success');
      expect(api.queryUserTableItems).toHaveBeenCalledTimes(2);
      expect(screen.getByText('evt#1 / 2026')).toBeInTheDocument();
    });

    it('drops stale table-item failures after switching tables', async () => {
      const slowFirst = deferred<{ items: Record<string, unknown>[] }>();
      vi.mocked(api.queryUserTableItems).mockImplementation(async (tableName) => {
        if (tableName === SAMPLE_TABLE.name) return slowFirst.promise;
        return { items: [{ pk: 'evt#1', sk: '2026', kind: 'click' }] };
      });

      const { rerender } = render(
        <UserTablesView
          csrfToken="csrf-user"
          locale="en"
          selectedTableName={SAMPLE_TABLE.name}
          onSelectTableName={vi.fn()}
        />,
        { wrapper: Providers },
      );

      await waitFor(() => {
        expect(api.queryUserTableItems).toHaveBeenCalledWith(
          SAMPLE_TABLE.name,
          expect.anything(),
          'csrf-user',
          undefined,
        );
      });

      rerender(
        <UserTablesView
          csrfToken="csrf-user"
          locale="en"
          selectedTableName={SECOND_TABLE.name}
          onSelectTableName={vi.fn()}
        />,
      );

      expect(await screen.findByText('evt#1 / 2026')).toBeInTheDocument();

      slowFirst.reject(new api.ApiError(500, 'stale table error'));
      await waitFor(() => {
        expect(screen.getByText('evt#1 / 2026')).toBeInTheDocument();
      });
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(screen.queryByRole('status')).not.toBeInTheDocument();
    });
  });
});
