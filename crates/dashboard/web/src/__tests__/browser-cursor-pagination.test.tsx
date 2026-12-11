import {
  act,
  fireEvent,
  render,
  renderHook,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { PropsWithChildren } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { TableOverviewView, UploadSession, UserCatalogResponse } from '@/lib/types';
import { BucketsView } from '@/views/user/BucketsView';
import { FilesView } from '@/views/user/FilesView';
import { UserTablesView } from '@/views/user/UserTablesView';
import { useBucketsView } from '@/views/user/useBucketsView';
import { RegistryView } from '@/views/user/RegistryView';
import { useCursorPage } from '@/hooks/useCursorPage';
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
    getRegistry: vi.fn(),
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

const OPAQUE_CURSOR = 'opaque/+?=next';

function pageButton(pagination: string, button: 'Next page' | 'Previous page' | 'First page') {
  return within(screen.getByRole('navigation', { name: pagination })).getByRole('button', {
    name: button,
  });
}

describe('Server cursor pagination (#1343)', () => {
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
      shares: [
        { id: 'share-1', name: 'shared-docs', host: 'localhost', port: 2049, read_only: false },
      ],
      dav_endpoint: null,
    });
    vi.mocked(api.getUserTables).mockResolvedValue({
      tables: [SAMPLE_TABLE, SECOND_TABLE],
      can_create: false,
    });
  });

  it('retains only the current page, retires stale cursor responses and obtains a fresh continuation after going back', async () => {
    const late = deferred<{ next_cursor: string; rows: string[] }>();
    let firstLoads = 0;
    const load = vi.fn(async (key: string, cursor: string | null) => {
      if (key === 'A' && cursor === OPAQUE_CURSOR) return late.promise;
      if (key === 'B') return { rows: ['B'], next_cursor: null };
      if (cursor === 'renewed') return { rows: ['A2'], next_cursor: null };
      if (cursor === 'after-back') return { rows: ['A3'], next_cursor: null };
      firstLoads += 1;
      return {
        rows: ['A1'],
        next_cursor: firstLoads === 1 ? OPAQUE_CURSOR : firstLoads === 2 ? 'renewed' : 'after-back',
      };
    });
    const { result, rerender } = renderHook(
      ({ key }) => useCursorPage(key, (cursor) => load(key, cursor), []),
      { initialProps: { key: 'A' } },
    );
    await waitFor(() => expect(result.current.data?.rows).toEqual(['A1']));
    const retiredNext = result.current.navigation.next;
    act(() => {
      retiredNext();
      retiredNext();
    });
    await waitFor(() => expect(load).toHaveBeenLastCalledWith('A', OPAQUE_CURSOR));
    expect(load).toHaveBeenCalledTimes(2);
    expect(result.current.data).toBeUndefined();
    rerender({ key: 'B' });
    await waitFor(() => expect(result.current.data?.rows).toEqual(['B']));
    rerender({ key: 'A' });
    await waitFor(() => expect(result.current.data?.next_cursor).toBe('renewed'));
    await act(async () => late.resolve({ rows: ['retired'], next_cursor: 'retired-next' }));
    act(() => retiredNext());
    expect(result.current.data?.rows).toEqual(['A1']);
    expect(result.current.navigation.page).toBe(1);
    act(() => result.current.navigation.next());
    await waitFor(() => expect(result.current.data?.rows).toEqual(['A2']));
    expect(result.current.navigation.hasNext).toBe(false);
    act(() => result.current.navigation.previous());
    await waitFor(() => expect(result.current.data?.rows).toEqual(['A1']));
    expect(load).toHaveBeenLastCalledWith('A', null);
    expect(result.current.data?.next_cursor).toBe('after-back');
    act(() => result.current.navigation.next());
    await waitFor(() => expect(result.current.data?.rows).toEqual(['A3']));
    expect(load).toHaveBeenLastCalledWith('A', 'after-back');
  });

  it('paginates repositories and image references and resets cursors for a submitted prefix or mode', async () => {
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (params?.repository) {
        const reference = params.manifests ? 'sha256:manifest' : params.after ? 'v2' : 'v1';
        return {
          configured: true,
          items: [
            {
              reference,
              digest: 'sha256:digest',
              media_type: 'application/json',
              manifest_bytes: 10,
            },
          ],
          next_cursor: params.manifests || params.after ? null : 'image/+?=cursor',
        };
      }
      return {
        configured: true,
        items: params?.prefix ? ['filtered/repo'] : params?.after ? ['org/repo'] : [],
        next_cursor: params?.prefix || params?.after ? null : OPAQUE_CURSOR,
      };
    });
    const selectRepo = vi.fn();
    const { rerender } = render(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo={null}
        onSelectRepo={selectRepo}
      />,
      { wrapper: Providers },
    );
    await screen.findByText('No items on this page. More results may be available.');
    expect(screen.queryByText('No accessible repositories.')).not.toBeInTheDocument();
    fireEvent.click(pageButton('Repositories pagination', 'Next page'));
    await screen.findByText('org/repo');
    expect(api.getRegistry).toHaveBeenLastCalledWith(
      { prefix: '', after: OPAQUE_CURSOR },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    fireEvent.click(pageButton('Repositories pagination', 'Previous page'));
    await screen.findByText('No items on this page. More results may be available.');
    fireEvent.click(pageButton('Repositories pagination', 'Next page'));
    await screen.findByText('org/repo');
    const prefix = screen.getByPlaceholderText('Filter by prefix...');
    fireEvent.change(prefix, { target: { value: 'filtered' } });
    fireEvent.submit(prefix.closest('form')!);
    await screen.findByText('filtered/repo');
    expect(api.getRegistry).toHaveBeenLastCalledWith(
      { prefix: 'filtered' },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    expect(
      screen.queryByRole('navigation', { name: 'Repositories pagination' }),
    ).not.toBeInTheDocument();
    rerender(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo="org/repo"
        onSelectRepo={selectRepo}
      />,
    );
    await screen.findByRole('button', { name: 'v1' });
    fireEvent.click(pageButton('Registry images pagination', 'Next page'));
    await screen.findByRole('button', { name: 'v2' });
    expect(api.getRegistry).toHaveBeenLastCalledWith(
      { repository: 'org/repo', manifests: false, after: 'image/+?=cursor' },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() =>
      expect(pageButton('Registry images pagination', 'Previous page')).toBeEnabled(),
    );
    fireEvent.click(pageButton('Registry images pagination', 'Previous page'));
    await screen.findByRole('button', { name: 'v1' });
    fireEvent.click(pageButton('Registry images pagination', 'Next page'));
    await screen.findByRole('button', { name: 'v2' });
    const user = userEvent.setup();
    await user.click(screen.getByRole('tab', { name: 'Manifests' }));
    await screen.findByRole('button', { name: 'sha256:manifest' });
    expect(api.getRegistry).toHaveBeenLastCalledWith(
      { repository: 'org/repo', manifests: true },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    expect(
      screen.queryByRole('navigation', { name: 'Registry images pagination' }),
    ).not.toBeInTheDocument();
  });

  it('follows an empty filtered object page, refreshes the current cursor and resets on prefix or branch changes', async () => {
    vi.mocked(api.getCatalog).mockImplementation(async (params) => {
      if (!params?.bucket) return { buckets: ['photos'] };
      if (params.prefix === 'docs/' && !params.after) {
        return {
          objects: [{ key: 'docs/', size: 0, modified_unix_seconds: 1 }],
          next_cursor: OPAQUE_CURSOR,
        };
      }
      return {
        objects: [
          {
            key: params.after ? 'docs/second.txt' : 'root.txt',
            size: 1,
            modified_unix_seconds: 1,
          },
        ],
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
    await screen.findByText('root.txt');
    const prefix = screen.getByLabelText('Key prefix');
    fireEvent.change(prefix, { target: { value: 'docs/' } });
    fireEvent.submit(prefix.closest('form')!);
    expect(
      await screen.findByText('No items on this page. More results may be available.'),
    ).toBeInTheDocument();
    expect(screen.queryByText('No objects in this prefix.')).not.toBeInTheDocument();
    expect(pageButton('Objects pagination', 'Previous page')).toBeDisabled();
    fireEvent.click(pageButton('Objects pagination', 'Next page'));
    expect(await screen.findByText('second.txt')).toBeInTheDocument();
    expect(pageButton('Objects pagination', 'Next page')).toBeDisabled();
    expect(api.getCatalog).toHaveBeenLastCalledWith(
      { bucket: 'photos', prefix: 'docs/', after: OPAQUE_CURSOR, limit: 20, folders: true },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() =>
      expect(api.getCatalog).toHaveBeenLastCalledWith(
        expect.objectContaining({ after: OPAQUE_CURSOR }),
        expect.anything(),
      ),
    );
    fireEvent.click(pageButton('Objects pagination', 'Previous page'));
    await screen.findByText('No items on this page. More results may be available.');
    fireEvent.click(pageButton('Objects pagination', 'Next page'));
    await screen.findByText('second.txt');
    fireEvent.change(screen.getByLabelText('As-Of timestamp ms'), {
      target: { value: '1700000000500' },
    });
    await screen.findByText('root.txt');
    expect(api.getCatalog).toHaveBeenLastCalledWith(
      expect.objectContaining({ prefix: '', after: null }),
      expect.objectContaining({ asOfMs: 1700000000500 }),
    );
    expect(
      screen.queryByRole('navigation', { name: 'Objects pagination' }),
    ).not.toBeInTheDocument();
  });

  it('keeps pending upload continuations independent of object pagination, even when the first session page is empty', async () => {
    vi.mocked(api.getCatalog).mockImplementation(async (params) =>
      params?.bucket
        ? { objects: [], resumable: true, next_cursor: params.after ? null : 'object-next' }
        : { buckets: ['photos'] },
    );
    vi.mocked(api.uploadCommand).mockImplementation(async (_ctx, _op, extra) =>
      extra?.after
        ? ({ sessions: [SAMPLE_SESSION], next_cursor: null } as never)
        : ({ sessions: [], next_cursor: OPAQUE_CURSOR } as never),
    );
    render(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="photos"
        onSelectBucket={vi.fn()}
      />,
      { wrapper: Providers },
    );
    await screen.findByRole('navigation', { name: 'Unfinished Uploads' });
    const catalogCalls = vi.mocked(api.getCatalog).mock.calls.length;
    fireEvent.click(pageButton('Unfinished Uploads', 'Next page'));
    await screen.findByText('archive.tar');
    expect(api.uploadCommand).toHaveBeenLastCalledWith(
      { csrf: 'csrf-user', kind: 'objects', share: 'photos', path: '' },
      'list',
      { after: OPAQUE_CURSOR },
      { signal: expect.any(AbortSignal) },
    );
    expect(api.getCatalog).toHaveBeenCalledTimes(catalogCalls);
    fireEvent.click(pageButton('Objects pagination', 'Next page'));
    await waitFor(() => expect(api.getCatalog).toHaveBeenCalledTimes(catalogCalls + 1));
    expect(screen.getByText('archive.tar')).toBeInTheDocument();
    expect(api.uploadCommand).toHaveBeenCalledTimes(2);
    fireEvent.click(pageButton('Unfinished Uploads', 'Previous page'));
    await waitFor(() => expect(pageButton('Unfinished Uploads', 'Next page')).toBeEnabled());
    expect(screen.queryByText('archive.tar')).not.toBeInTheDocument();
    expect(api.uploadCommand).toHaveBeenLastCalledWith(
      expect.objectContaining({ path: '' }),
      'list',
      { after: null },
      expect.anything(),
    );
    fireEvent.click(pageButton('Unfinished Uploads', 'Next page'));
    await screen.findByText('archive.tar');
    const prefix = screen.getByLabelText('Key prefix');
    fireEvent.change(prefix, { target: { value: 'nested/' } });
    fireEvent.submit(prefix.closest('form')!);
    await waitFor(() =>
      expect(api.uploadCommand).toHaveBeenLastCalledWith(
        expect.objectContaining({ path: 'nested/' }),
        'list',
        { after: null },
        expect.anything(),
      ),
    );
    await waitFor(() => expect(pageButton('Unfinished Uploads', 'Previous page')).toBeDisabled());
  });

  it('retires a bucket continuation when switching branches before that page settles', async () => {
    const late = deferred<UserCatalogResponse>();
    vi.mocked(api.getCatalog).mockImplementation(async (params, options) => {
      if (!params?.bucket) return { buckets: ['photos'] };
      if (params.after) return late.promise;
      return options?.branchName
        ? { objects: [{ key: 'branched.txt', size: 1, modified_unix_seconds: 1 }] }
        : { objects: [], next_cursor: OPAQUE_CURSOR };
    });
    const { result } = renderHook(
      () => useBucketsView({ csrfToken: 'csrf-user', selectedBucket: 'photos' }),
      { wrapper: Providers },
    );
    await waitFor(() => expect(result.current.objectNavigation.canAdvance).toBe(true));
    act(() => result.current.objectNavigation.next());
    await waitFor(() =>
      expect(api.getCatalog).toHaveBeenLastCalledWith(
        expect.objectContaining({ after: OPAQUE_CURSOR }),
        expect.anything(),
      ),
    );
    act(() => result.current.setSelectedBranch('snapshot'));
    await waitFor(() => expect(result.current.catalogPage?.objects?.[0]?.key).toBe('branched.txt'));
    await act(async () => late.resolve({ objects: [], next_cursor: 'retired' }));
    expect(result.current.catalogPage?.objects?.[0]?.key).toBe('branched.txt');
    expect(result.current.objectNavigation.page).toBe(1);
    expect(result.current.objectNavigation.hasNext).toBe(false);
    expect(api.getCatalog).toHaveBeenLastCalledWith(
      expect.objectContaining({ after: null }),
      expect.objectContaining({ branchName: 'snapshot' }),
    );
  });

  it('uses directory continuations across a failed next page, retry, previous and a new path', async () => {
    const entry = {
      name: 'next.txt',
      kind: 'file' as const,
      size: 1,
      modified_unix_seconds: 1,
      mode: 0o644,
      uid: 0,
      gid: 0,
    };
    vi.mocked(api.listFiles)
      .mockResolvedValueOnce({ entries: [], next_cursor: OPAQUE_CURSOR })
      .mockRejectedValueOnce(new api.ApiError(503, 'next page failed'))
      .mockResolvedValueOnce({ entries: [entry], next_cursor: null })
      .mockResolvedValueOnce({ entries: [], next_cursor: OPAQUE_CURSOR })
      .mockResolvedValueOnce({ entries: [entry], next_cursor: 'empty-tail' })
      .mockResolvedValueOnce({ entries: [], next_cursor: null })
      .mockResolvedValueOnce({ entries: [], next_cursor: null });
    render(
      <FilesView
        csrfToken="csrf-user"
        locale="en"
        selectedShareId="share-1"
        onSelectShareId={vi.fn()}
      />,
      { wrapper: Providers },
    );
    await screen.findByText('No items on this page. More results may be available.');
    expect(api.listFiles).toHaveBeenCalledTimes(1);
    fireEvent.click(pageButton('Files pagination', 'Next page'));
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load Files');
    expect(screen.queryByText('This directory is empty.')).not.toBeInTheDocument();
    expect(pageButton('Files pagination', 'Previous page')).toBeEnabled();
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    await screen.findByText('next.txt');
    expect(api.listFiles).toHaveBeenLastCalledWith(
      { share: 'share-1', path: '', after: OPAQUE_CURSOR, limit: api.FILE_LIST_PAGE_SIZE },
      expect.objectContaining({ csrf: 'csrf-user', signal: expect.any(AbortSignal) }),
    );
    fireEvent.click(pageButton('Files pagination', 'Previous page'));
    await screen.findByText('No items on this page. More results may be available.');
    fireEvent.click(pageButton('Files pagination', 'Next page'));
    await screen.findByText('next.txt');
    fireEvent.click(pageButton('Files pagination', 'Next page'));
    await screen.findByText('No items on this page.');
    expect(pageButton('Files pagination', 'Next page')).toBeDisabled();
    expect(pageButton('Files pagination', 'First page')).toBeEnabled();
    expect(screen.getByText('Page 3')).toBeInTheDocument();
    expect(screen.queryByText('This directory is empty.')).not.toBeInTheDocument();
    const path = screen.getByLabelText('Directory path');
    fireEvent.change(path, { target: { value: 'nested' } });
    fireEvent.submit(path.closest('form')!);
    await screen.findByText('This directory is empty.');
    expect(api.listFiles).toHaveBeenLastCalledWith(
      expect.objectContaining({ path: 'nested', after: null }),
      expect.anything(),
    );
    expect(screen.queryByRole('navigation', { name: 'Files pagination' })).not.toBeInTheDocument();
  });

  it('retains the table continuation on refresh and drops it for a new submitted query', async () => {
    vi.mocked(api.queryUserTableItems).mockImplementation(async (_table, query) => ({
      items: [
        { pk: query.mode === 'query' ? 'filtered' : query.cursor ? 'second' : 'first', sk: 'v1' },
      ],
      next_cursor: query.mode === 'scan' && !query.cursor ? OPAQUE_CURSOR : null,
    }));
    const user = userEvent.setup();
    render(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={SAMPLE_TABLE.name}
        onSelectTableName={vi.fn()}
      />,
      { wrapper: Providers },
    );
    await screen.findByText('first / v1');
    fireEvent.click(pageButton('Table items pagination', 'Next page'));
    await screen.findByText('second / v1');
    expect(screen.queryByText('first / v1')).not.toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'scan', limit: 100, cursor: OPAQUE_CURSOR },
      'csrf-user',
      undefined,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(api.queryUserTableItems).toHaveBeenCalledTimes(3));
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'scan', limit: 100, cursor: OPAQUE_CURSOR },
      'csrf-user',
      undefined,
    );
    await user.click(screen.getByRole('combobox', { name: 'Item query mode' }));
    await user.click(await screen.findByRole('option', { name: 'Query' }));
    fireEvent.change(screen.getByPlaceholderText('pk value'), { target: { value: 'filtered' } });
    fireEvent.click(screen.getByRole('button', { name: 'Run' }));
    await screen.findByText('filtered / v1');
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'query', pk: 'filtered', limit: 100 },
      'csrf-user',
      undefined,
    );
    expect(
      screen.queryByRole('navigation', { name: 'Table items pagination' }),
    ).not.toBeInTheDocument();
  });
});
