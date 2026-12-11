import * as React from 'react';
import { act, fireEvent, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { BucketQuotaIlmSummary, UploadSession } from '@/lib/types';
import { resumableUpload } from '@/lib/upload';
import { BucketsView } from '@/views/user/BucketsView';
import { useBucketUploads } from '@/views/user/useBucketUploads';
import { storageListWireResponse } from './storageListWireFixture';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getBucketQuotaIlmSummary: vi.fn(),
    listUserBranches: vi.fn(),
    listUserProjections: vi.fn(),
    listUserAutoRag: vi.fn(),
    uploadCommand: vi.fn(),
    uploadFile: vi.fn(),
  };
});

vi.mock('@/lib/upload', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/upload')>()),
  resumableUpload: vi.fn(),
}));

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function pendingSession(id: string, path: string): UploadSession {
  return {
    id,
    path,
    status: 'open',
    part_bytes: 1024,
    expires_at: 1_900_000_000,
    source: { name: path, size: 4, modified: 0, fingerprint: 'abc', content_type: 'text/plain' },
  };
}

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

describe('BucketsView interactive flows, validation, pagination, and error banners', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.listUserBranches).mockResolvedValue([]);
    vi.mocked(api.listUserProjections).mockResolvedValue([]);
    vi.mocked(api.listUserAutoRag).mockResolvedValue([]);
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({ bucket: 'ml-data', ilm_rules: [] });
  });

  it('filters buckets, paginates >10 buckets, and calls onSelectBucket on click', async () => {
    const user = userEvent.setup();
    const onSelectBucket = vi.fn();
    const bucketNames = Array.from({ length: 12 }, (_, i) => `bucket-${String(i + 1).padStart(2, '0')}`);

    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: bucketNames,
      endpoint: 'https://s3.gamja.local',
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });

    wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket={null}
        onSelectBucket={onSelectBucket}
      />,
    );

    expect(await screen.findByText('bucket-01')).toBeInTheDocument();
    expect(screen.queryByText('bucket-11')).not.toBeInTheDocument();

    // Navigate to page 2 of Buckets pagination
    const pagination = screen.getByRole('navigation', { name: 'Buckets pagination' });
    await user.click(within(pagination).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('bucket-11')).toBeInTheDocument();
    expect(screen.getByText('bucket-12')).toBeInTheDocument();

    // Filter resets back to page 1 and narrows results
    await user.type(screen.getByLabelText('Filter buckets'), 'bucket-05');
    expect(screen.getByText('bucket-05')).toBeInTheDocument();
    expect(screen.queryByText('bucket-11')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'bucket-05' }));
    expect(onSelectBucket).toHaveBeenCalledWith('bucket-05');
  });

  it('displays the inventory endpoint and CLI snippet, then clears them on an unconfigured endpoint', async () => {
    const user = userEvent.setup();
    const configuredEndpoint = 'https://s3.gamja.local';
    let endpoint: string | null = configuredEndpoint;
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog).mockImplementation(async (params) =>
      params?.bucket
        ? {
            prefixes: [],
            objects: [{ key: 'README.md', size: 128, modified_unix_seconds: 1_700_000_000 }],
            next_cursor: null,
          }
        : { buckets: ['ml-data'], endpoint },
    );

    function Harness() {
      const [bucket, setBucket] = React.useState<string | null>(null);
      return (
        <BucketsView
          csrfToken="csrf-user"
          locale="en"
          selectedBucket={bucket}
          onSelectBucket={setBucket}
        />
      );
    }

    wrap(<Harness />);

    expect(await screen.findByText(configuredEndpoint)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'ml-data' }));
    expect(await screen.findByText('README.md')).toBeInTheDocument();
    const command = `aws --endpoint-url '${configuredEndpoint}' s3 ls 's3://ml-data/'`;
    expect(await screen.findByText(command)).toBeInTheDocument();
    expect(screen.getByText('S3 CLI Connection')).toBeInTheDocument();

    // A successful inventory refresh with null must clear the previous endpoint.
    endpoint = null;
    await user.click(screen.getByRole('button', { name: 'All buckets' }));
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const endpointCard = screen.getByText('S3 Endpoint').parentElement!;
    expect(await within(endpointCard).findByText('-')).toBeInTheDocument();
    expect(screen.queryByText(configuredEndpoint)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'ml-data' }));
    expect(await screen.findByText('README.md')).toBeInTheDocument();
    expect(screen.queryByText('S3 CLI Connection')).not.toBeInTheDocument();
    expect(screen.queryByText(command)).not.toBeInTheDocument();
  });

  it('shows no endpoint when the catalog service is absent', async () => {
    vi.mocked(api.getCatalog).mockResolvedValue({ buckets: [], objects: [], next_cursor: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });

    wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket={null}
        onSelectBucket={vi.fn()}
      />,
    );

    expect(await screen.findByText('No accessible buckets found.')).toBeInTheDocument();
    const endpointCard = screen.getByText('S3 Endpoint').parentElement!;
    expect(within(endpointCard).getByText('-')).toBeInTheDocument();
  });

  it('keeps the list page to buckets and opens Mount on the bucket Projections tab', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({ buckets: ['ml-data'], prefixes: [], objects: [] });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });

    function Harness() {
      const [bucket, setBucket] = React.useState<string | null>(null);
      return <BucketsView csrfToken="csrf-user" locale="en" selectedBucket={bucket} onSelectBucket={setBucket} />;
    }
    wrap(<Harness />);

    await user.click(await screen.findByRole('button', { name: 'Mount bucket ml-data' }));
    expect(screen.queryByText('Auto-RAG Pipelines')).not.toBeInTheDocument();

    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Projections' })).toHaveAttribute('aria-selected', 'true');

    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('button', { name: 'All buckets' }));
    expect(await screen.findByRole('button', { name: 'Mount bucket ml-data' })).toBeInTheDocument();
    expect(screen.queryByRole('tab')).not.toBeInTheDocument();
  });

  it('shows a persistent, retryable error instead of an empty list when buckets fail to load', async () => {
    const user = userEvent.setup();
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog)
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({ buckets: ['ml-data'], prefixes: [], objects: [] });

    wrap(<BucketsView csrfToken="csrf-user" locale="en" selectedBucket={null} onSelectBucket={vi.fn()} />);

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load Buckets');
    expect(screen.queryByText('No accessible buckets found.')).not.toBeInTheDocument();

    await user.click(within(alert).getByRole('button', { name: /Try again/ }));
    expect(await screen.findByText('ml-data')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('keeps buckets listed and flags usage as unavailable when only usage fails', async () => {
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog).mockResolvedValue({ buckets: ['ml-data'], prefixes: [], objects: [] });
    vi.mocked(api.getUserUsage).mockRejectedValue(new api.ApiError(500));

    wrap(<BucketsView csrfToken="csrf-user" locale="en" selectedBucket={null} onSelectBucket={vi.fn()} />);

    expect(await screen.findByText('ml-data')).toBeInTheDocument();
    expect(await screen.findByText('Bucket usage is unavailable.')).toBeInTheDocument();
  });

  it('maps create-bucket 409, 403, and generic validation errors to inline banners before succeeding', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [],
    });
    vi.mocked(api.containerCommand)
      .mockResolvedValueOnce({ containers: [], can_create: true }) // initial list
      .mockRejectedValueOnce(new api.ApiError(409))
      .mockRejectedValueOnce(new api.ApiError(403))
      .mockRejectedValueOnce(new api.ApiError(400))
      .mockResolvedValueOnce({ ok: true }) // create succeeds
      .mockResolvedValueOnce({ containers: [], can_create: true }); // reload list

    wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket={null}
        onSelectBucket={vi.fn()}
      />,
    );

    await user.click(await screen.findByRole('button', { name: 'New bucket' }));
    const dialog = await screen.findByRole('dialog');
    const createBtn = within(dialog).getByRole('button', { name: 'Create' });
    expect(createBtn).toBeDisabled();

    const input = within(dialog).getByPlaceholderText('project-data');
    await user.type(input, 'dup-bucket');
    expect(createBtn).toBeEnabled();

    await user.click(createBtn);
    expect(await within(dialog).findByText('Bucket already exists.')).toBeInTheDocument();

    await user.click(createBtn);
    expect(await within(dialog).findByText('Access denied for this bucket name.')).toBeInTheDocument();

    await user.click(createBtn);
    expect(
      await within(dialog).findByText('Check bucket name (3-63 lowercase alphanumeric or hyphen).'),
    ).toBeInTheDocument();

    await user.click(createBtn);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(await screen.findByText('Bucket dup-bucket created.')).toBeInTheDocument();
  });

  it('confirms bucket deletion via AlertDialog and surfaces 409 conflict toast', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['temp-data'],
      prefixes: [],
      objects: [],
    });
    vi.mocked(api.containerCommand)
      .mockResolvedValueOnce({
        containers: [{ kind: 'bucket', name: 'temp-data', revision: 7, can_delete: true }],
        can_create: true,
      })
      .mockRejectedValueOnce(new api.ApiError(409))
      .mockResolvedValueOnce({ ok: true })
      .mockResolvedValueOnce({ containers: [], can_create: true });

    wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket={null}
        onSelectBucket={vi.fn()}
      />,
    );

    await user.click(await screen.findByRole('button', { name: 'More actions: temp-data' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete bucket temp-data' }));
    const alertDlg = await screen.findByRole('alertdialog');
    await user.click(within(alertDlg).getByRole('button', { name: 'Delete' }));
    expect(
      await screen.findByText('Bucket is not empty or has unfinished uploads.'),
    ).toBeInTheDocument();

    await user.click(await screen.findByRole('button', { name: 'More actions: temp-data' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete bucket temp-data' }));
    const secondAlert = await screen.findByRole('alertdialog');
    await user.click(within(secondAlert).getByRole('button', { name: 'Delete' }));
    await waitFor(() =>
      expect(api.containerCommand).toHaveBeenCalledWith(
        { operation: 'delete', kind: 'bucket', name: 'temp-data', revision: 7 },
        'csrf-user',
      ),
    );
    expect(await screen.findByText('Bucket temp-data deleted.')).toBeInTheDocument();
  });

  it('loads object pages and capabilities through the strict server listing wire contract', async () => {
    const { getCatalog } = await vi.importActual<typeof api>('@/lib/api');
    vi.mocked(api.getCatalog).mockImplementation(getCatalog);
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    const cursor = 'object/opaque+==';
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (path, init) => {
      expect(path).toBe('/console/api/user/catalog');
      if (init?.method !== 'POST') return Response.json({ buckets: ['ml-data'] });
      return storageListWireResponse(init, (after) => ({
        objects: [{
          key: after === null ? 'first.txt' : 'second.txt',
          size: 1,
          modified_unix_seconds: 1,
        }],
        next_cursor: after === null ? cursor : null,
        can_upload: true,
        can_mkdir: true,
      }));
    });

    try {
      const { unmount } = wrap(
        <BucketsView
          csrfToken="csrf-user"
          locale="en"
          selectedBucket="ml-data"
          onSelectBucket={vi.fn()}
        />,
      );
      expect(await screen.findByText('first.txt')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled();
      expect(screen.getByRole('button', { name: 'New folder' })).toBeEnabled();
      const pagination = screen.getByRole('navigation', { name: 'Objects pagination' });
      fireEvent.click(within(pagination).getByRole('button', { name: 'Next page' }));
      expect(await screen.findByText('second.txt')).toBeInTheDocument();
      expect(screen.queryByText('first.txt')).not.toBeInTheDocument();
      expect(within(pagination).getByRole('button', { name: 'Next page' })).toBeDisabled();
      expect(
        fetchMock.mock.calls
          .filter(([, init]) => init?.method === 'POST')
          .map(([, init]) => JSON.parse(String(init?.body))),
      ).toEqual([
        { bucket: 'ml-data', prefix: '', after: null, limit: 20, folders: true },
        { bucket: 'ml-data', prefix: '', after: cursor, limit: 20, folders: true },
      ]);
      unmount();
    } finally {
      fetchMock.mockRestore();
      vi.mocked(api.getCatalog).mockReset();
    }
  });

  it('navigates folders, prefix search form, and breadcrumbs inside a selected bucket', async () => {
    const user = userEvent.setup();
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog).mockImplementation(async (params) => {
      if (!params?.bucket) {
        return { buckets: ['ml-data'], prefixes: [], objects: [] };
      }
      if (params.prefix === 'datasets/') {
        return {
          buckets: ['ml-data'],
          prefixes: [],
          objects: [
            { key: 'datasets/train.parquet', size: 4096, modified_unix_seconds: 1_700_000_000 },
          ],
        };
      }
      return {
        buckets: ['ml-data'],
        prefixes: ['datasets/'],
        objects: [{ key: 'README.md', size: 128, modified_unix_seconds: 1_700_000_000 }],
      };
    });

    wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    expect(await screen.findByText('README.md')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'datasets/' }));
    expect(await screen.findByText('train.parquet')).toBeInTheDocument();

    // Navigate back to root via bucket breadcrumb
    await user.click(screen.getByRole('button', { name: 'ml-data' }));
    expect(await screen.findByText('README.md')).toBeInTheDocument();

    // Search prefix via input form
    const prefixInput = screen.getByLabelText('Key prefix');
    await user.type(prefixInput, 'datasets/');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(await screen.findByText('train.parquet')).toBeInTheDocument();
  });

  it('shows inline access-denied on 403 and server error on 500 when loading bucket objects', async () => {
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog).mockImplementation(async (params) => {
      if (!params?.bucket) return { buckets: ['secret-bucket'], prefixes: [], objects: [] };
      throw new api.ApiError(403);
    });

    const { rerender } = wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="secret-bucket"
        onSelectBucket={vi.fn()}
      />,
    );

    const deniedRow = await screen.findByRole('row', { name: /HTTP 403/ });
    const denied = within(deniedRow).getByRole('alert');
    expect(denied).toHaveTextContent('Could not load Objects');
    expect(denied).toHaveTextContent('Your account does not have permission to view this.');
    expect(within(denied).getByRole('button', { name: 'Try again' })).toBeInTheDocument();

    vi.mocked(api.getCatalog).mockImplementation(async (params) => {
      if (!params?.bucket) return { buckets: ['broken-bucket'], prefixes: [], objects: [] };
      throw new api.ApiError(500);
    });

    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <BucketsView
            csrfToken="csrf-user"
            locale="en"
            selectedBucket="broken-bucket"
            onSelectBucket={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    const failedRow = await screen.findByRole('row', { name: /HTTP 500/ });
    const failed = within(failedRow).getByRole('alert');
    expect(failed).toHaveTextContent('Could not load Objects');
    expect(failed).toHaveTextContent('The server reported an internal error.');
    expect(within(failed).getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.queryByText('No objects in this prefix.')).not.toBeInTheDocument();
  });

  it('lists unfinished resumable uploads, discards a session, and enforces max_upload_bytes guard', async () => {
    const user = userEvent.setup();
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog).mockImplementation(async (params) => {
      if (!params?.bucket) return { buckets: ['ml-data'], prefixes: [], objects: [] };
      return {
        buckets: ['ml-data'],
        prefixes: [],
        objects: [],
        resumable: true,
        can_upload: true,
        max_upload_bytes: 100,
      };
    });
    const discard = deferred<Awaited<ReturnType<typeof api.uploadCommand>>>();
    vi.mocked(api.uploadCommand)
      .mockResolvedValueOnce({
        sessions: [
          {
            id: 'up-pending-1',
            path: 'big-model.bin',
            status: 'open',
            part_bytes: 1024,
            expires_at: 1_900_000_000,
            source: { name: 'big-model.bin', size: 2048, modified: 1_700_000_000, fingerprint: 'abc' },
          },
        ],
      } as unknown as Awaited<ReturnType<typeof api.uploadCommand>>)
      .mockReturnValueOnce(discard.promise)
      .mockResolvedValueOnce({ sessions: [] } as unknown as Awaited<ReturnType<typeof api.uploadCommand>>);

    const { container } = wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    expect(await screen.findByText('Unfinished Uploads')).toBeInTheDocument();
    expect(screen.getByText('big-model.bin')).toBeInTheDocument();

    // Discard pending upload
    await user.click(screen.getByRole('button', { name: 'Discard upload big-model.bin' }));
    await waitFor(() =>
      expect(api.uploadCommand).toHaveBeenCalledWith(
        { csrf: 'csrf-user', kind: 'objects', share: 'ml-data', path: 'big-model.bin' },
        'abort',
        { id: 'up-pending-1' },
      ),
    );
    expect(screen.getByRole('button', { name: 'Upload' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Resume upload big-model.bin' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Discard upload big-model.bin' })).toBeDisabled();
    expect(screen.queryByRole('progressbar', { name: 'Upload' })).not.toBeInTheDocument();
    await act(async () => discard.resolve({ ok: true } as unknown as Awaited<ReturnType<typeof api.uploadCommand>>));
    expect(await screen.findByText('Discarded unfinished upload.')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled());

    // Attempt uploading file larger than max_upload_bytes (100 B)
    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const oversized = new File([new Uint8Array(256)], 'huge.bin', { type: 'application/octet-stream' });
    fireEvent.change(fileInput, { target: { files: [oversized] } });

    expect(await screen.findByText(/huge\.bin exceeds max upload size/)).toBeInTheDocument();
    expect(api.uploadFile).not.toHaveBeenCalled();
  });

  it('disables all pending actions during transfers and preserves progress and cancel ownership', async () => {
    const first = deferred<unknown>();
    const second = deferred<UploadSession>();
    const sessions = [pendingSession('up-1', 'first.txt'), pendingSession('up-2', 'second.txt')];
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'], prefixes: [], objects: [], resumable: true, can_upload: true,
    });
    vi.mocked(api.uploadCommand).mockResolvedValue({ sessions } as unknown as Awaited<ReturnType<typeof api.uploadCommand>>);
    vi.mocked(api.uploadFile).mockReturnValueOnce(first.promise);
    vi.mocked(resumableUpload).mockReturnValueOnce(second.promise);

    const { container } = wrap(
      <BucketsView csrfToken="csrf-user" locale="en" selectedBucket="ml-data" onSelectBucket={vi.fn()} />,
    );
    await screen.findByText('Unfinished Uploads');
    const upload = screen.getByRole('button', { name: 'Upload' });
    const resume = (path: string) => screen.getByRole('button', { name: `Resume upload ${path}` });
    const discard = (path: string) => screen.getByRole('button', { name: `Discard upload ${path}` });
    const progress = () => screen.getByRole('progressbar', { name: 'Upload' });
    const [normalInput, resumeInput] = container.querySelectorAll<HTMLInputElement>('input[type="file"]');
    const file = new File(['data'], 'sample.txt');
    const busy = () => {
      expect(upload).toBeDisabled();
      for (const session of sessions) {
        expect(resume(session.path)).toBeDisabled();
        expect(discard(session.path)).toBeDisabled();
      }
    };

    // Simulate a chooser already open before a different upload starts.
    fireEvent.click(resume('first.txt'));
    fireEvent.change(normalInput, { target: { files: [file] } });
    const normalOptions = vi.mocked(api.uploadFile).mock.calls[0][4]!;
    busy();
    expect(progress()).toHaveAttribute('value', '0');
    fireEvent.change(resumeInput, { target: { files: [file] } });
    fireEvent.change(normalInput, { target: { files: [file] } });
    fireEvent.click(discard('first.txt'));
    expect(api.uploadFile).toHaveBeenCalledTimes(1);
    expect(resumableUpload).not.toHaveBeenCalled();
    act(() => normalOptions.onProgress!(0.25));
    expect(progress()).toHaveAttribute('value', '25');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(normalOptions.signal?.aborted).toBe(true);
    busy(); // Cancellation is not settlement.
    await act(async () => first.reject(new DOMException('Canceled', 'AbortError')));
    expect(upload).toBeEnabled();
    expect(resume('second.txt')).toBeEnabled();
    expect(discard('first.txt')).toBeEnabled();
    expect(screen.queryByRole('progressbar', { name: 'Upload' })).not.toBeInTheDocument();

    fireEvent.click(resume('second.txt'));
    fireEvent.change(resumeInput, { target: { files: [file] } });
    expect(resumableUpload).toHaveBeenCalledWith(
      { csrf: 'csrf-user', kind: 'objects', share: 'ml-data', path: 'second.txt' },
      file,
      expect.objectContaining({ session: sessions[1] }),
    );
    const resumeOptions = vi.mocked(resumableUpload).mock.calls[0][2]!;
    busy();
    act(() => resumeOptions.onProgress!(0.5, 'Part saved'));
    act(() => normalOptions.onProgress!(1)); // A stale callback cannot overwrite the new owner.
    expect(progress()).toHaveAttribute('value', '50');
    expect(screen.getByText('Part saved')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(resumeOptions.signal?.aborted).toBe(true);
    // Publication may already have succeeded; local cancellation does not abort a durable session.
    await act(async () => second.resolve(sessions[1]));
    expect(upload).toBeEnabled();
    expect(screen.queryByRole('progressbar', { name: 'Upload' })).not.toBeInTheDocument();
    act(() => resumeOptions.onProgress!(1, 'Late completion'));
    expect(screen.queryByRole('progressbar', { name: 'Upload' })).not.toBeInTheDocument();
    expect(vi.mocked(api.uploadCommand).mock.calls.every(([, command]) => command === 'list')).toBe(true);
  });

  it('admits only one operation even before rerender and retains ownership through reload', async () => {
    const transfer = deferred<UploadSession>();
    const reload = deferred<void>();
    const session = pendingSession('up-1', 'first.txt');
    const file = new File(['data'], 'first.txt');
    vi.mocked(resumableUpload).mockReturnValueOnce(transfer.promise);
    const onReloadObjects = vi.fn().mockReturnValue(reload.promise);
    const { result } = renderHook(() => useBucketUploads({
      csrfToken: 'csrf-user',
      selectedBucket: 'ml-data',
      prefix: '',
      catalogPage: { buckets: ['ml-data'], prefixes: [], objects: [], resumable: true },
      onReloadObjects,
      canDispatch: () => true,
    }), { wrapper: NotificationProvider });

    const idle = result.current;
    let owner!: Promise<void>;
    act(() => {
      owner = idle.performUpload(file, session);
      void idle.performUpload(file);
      void idle.performUpload(file, pendingSession('up-2', 'second.txt'));
      void idle.handleDiscardUpload(session);
      idle.cancelUpload();
    });
    expect(resumableUpload).toHaveBeenCalledTimes(1);
    expect(api.uploadFile).not.toHaveBeenCalled();
    expect(api.uploadCommand).not.toHaveBeenCalled();
    expect(vi.mocked(resumableUpload).mock.calls[0][2]?.signal?.aborted).toBe(true);
    expect(result.current.uploadBusy).toBe(true);
    await act(async () => transfer.resolve(session));
    expect(onReloadObjects).toHaveBeenCalledTimes(1);
    expect(result.current.uploadBusy).toBe(true);
    await act(async () => {
      await idle.performUpload(file);
      await idle.handleDiscardUpload(session);
    });
    expect(api.uploadFile).not.toHaveBeenCalled();
    expect(api.uploadCommand).not.toHaveBeenCalled();
    await act(async () => {
      reload.resolve(undefined);
      await owner;
    });
    expect(result.current.uploadBusy).toBe(false);
    expect(result.current.uploadProgress).toBeNull();

    const discard = deferred<Awaited<ReturnType<typeof api.uploadCommand>>>();
    vi.mocked(api.uploadCommand).mockReturnValueOnce(discard.promise);
    act(() => {
      owner = idle.handleDiscardUpload(session);
      void idle.handleDiscardUpload(session);
      void idle.performUpload(file, session);
      void idle.performUpload(file);
    });
    expect(api.uploadCommand).toHaveBeenCalledTimes(1);
    expect(resumableUpload).toHaveBeenCalledTimes(1);
    expect(api.uploadFile).not.toHaveBeenCalled();
    expect(result.current.uploadBusy).toBe(true);
    expect(result.current.uploadProgress).toBeNull();
    await act(async () => {
      discard.reject(new Error('Discard failed'));
      await owner;
    });
    expect(result.current.uploadBusy).toBe(false);
    vi.mocked(api.uploadFile).mockResolvedValueOnce(undefined);
    await act(async () => idle.performUpload(file));
    expect(api.uploadFile).toHaveBeenCalledTimes(1);
    expect(result.current.uploadBusy).toBe(false);
  });

  it('ignores slow Bucket A quota/ILM summary when fast bucket switch selects Bucket B', async () => {
    let resolveBucketASummary!: (value: BucketQuotaIlmSummary) => void;
    const bucketASummaryPromise = new Promise<BucketQuotaIlmSummary>((resolve) => {
      resolveBucketASummary = resolve;
    });

    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog).mockImplementation(async (params) => {
      if (!params?.bucket) {
        return { buckets: ['bucket-a', 'bucket-b'], prefixes: [], objects: [] };
      }
      return {
        buckets: ['bucket-a', 'bucket-b'],
        prefixes: [],
        objects: [
          {
            key: `${params.bucket}-file.parquet`,
            size: 1024,
            modified_unix_seconds: 1_700_000_000,
          },
        ],
      };
    });
    vi.mocked(api.getBucketQuotaIlmSummary).mockImplementation((bucket) => {
      if (bucket === 'bucket-a') {
        return bucketASummaryPromise;
      }
      return Promise.resolve({
        bucket: 'bucket-b',
        used_bytes: 2 * 1024 * 1024,
        object_count: 222,
        soft_bytes: 5 * 1024 * 1024,
        hard_bytes: 10 * 1024 * 1024,
        ilm_rules: [
          { id: 'rule-b', prefix: 'logs/', action: 'expire', after_days: 30, enabled: true },
        ],
      });
    });

    const { rerender } = wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="bucket-a"
        onSelectBucket={vi.fn()}
      />,
    );

    await waitFor(() =>
      expect(api.getBucketQuotaIlmSummary).toHaveBeenCalledWith('bucket-a'),
    );

    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <BucketsView
            csrfToken="csrf-user"
            locale="en"
            selectedBucket="bucket-b"
            onSelectBucket={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    // Bucket B summary and objects both load cleanly without cancelling each other
    expect(await screen.findByText('bucket-b-file.parquet')).toBeInTheDocument();
    expect(await screen.findByText('222')).toBeInTheDocument();
    expect(screen.getByText('1/1 active')).toBeInTheDocument();

    // Now resolve stale slow summary for Bucket A
    await act(async () => {
      resolveBucketASummary({
        bucket: 'bucket-a',
        used_bytes: 1024,
        object_count: 111,
        soft_bytes: 2048,
        hard_bytes: 4096,
        ilm_rules: [],
      });
      await bucketASummaryPromise;
    });

    // Bucket B summary state must remain intact
    expect(screen.getByText('222')).toBeInTheDocument();
    expect(screen.getByText('1/1 active')).toBeInTheDocument();
    expect(screen.queryByText('111')).not.toBeInTheDocument();
    expect(screen.queryByText('No rules')).not.toBeInTheDocument();
  });

  it('refreshes both pending uploads and destination catalog when clicking Refresh on a completing upload row', async () => {
    const user = userEvent.setup();
    let published = false;
    const completingSession: UploadSession = {
      ...pendingSession('up-pub', 'weights.bin'),
      status: 'completing',
      expires_at: null,
      source: {
        name: 'weights.bin',
        size: 2048,
        modified: 1_700_000_000,
        fingerprint: 'abc',
        content_type: 'application/octet-stream',
      },
    };

    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getCatalog).mockImplementation(async (params) => {
      if (!params?.bucket) {
        return { buckets: ['ml-data'], endpoint: null };
      }
      return {
        prefixes: [],
        objects: published
          ? [{ key: 'weights.bin', size: 2048, modified_unix_seconds: 1_700_000_000 }]
          : [],
        next_cursor: null,
        can_upload: true,
        resumable: true,
      };
    });
    vi.mocked(api.uploadCommand).mockImplementation(async () => ({
      sessions: published ? [] : [completingSession],
      next_cursor: null,
    }));

    wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    const refreshRowButton = await screen.findByRole('button', { name: 'Refresh weights.bin' });
    const pendingRow = refreshRowButton.closest('tr')!;
    expect(within(pendingRow).getByText('Publishing')).toBeInTheDocument();
    expect(within(pendingRow).queryByRole('button', { name: 'Resume upload weights.bin' })).not.toBeInTheDocument();
    expect(within(pendingRow).queryByRole('button', { name: 'Discard upload weights.bin' })).not.toBeInTheDocument();
    expect(screen.getByText('No objects in this prefix.')).toBeInTheDocument();

    // Backend finishes publication: list excludes done sessions, catalog now contains weights.bin.
    published = true;
    await user.click(refreshRowButton);

    await waitFor(() => {
      expect(screen.queryByText('Unfinished Uploads')).not.toBeInTheDocument();
      expect(screen.queryByText('No objects in this prefix.')).not.toBeInTheDocument();
      expect(screen.getByText('weights.bin')).toBeInTheDocument();
    });
    expect(screen.queryByText('weights.bin uploaded.')).not.toBeInTheDocument();
    const bucketCatalogCalls = vi
      .mocked(api.getCatalog)
      .mock.calls.filter(([params]) => params?.bucket === 'ml-data');
    expect(bucketCatalogCalls.length).toBeGreaterThanOrEqual(2);
    expect(api.uploadCommand).toHaveBeenCalledTimes(2);
  });
});
