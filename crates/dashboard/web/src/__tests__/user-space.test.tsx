import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { parseSharePosix, ShareActionDialogs } from '@/components/user/files/ShareActionDialogs';
import * as api from '@/lib/api';
import { computeSourceFingerprint, hashRange, resumableUpload } from '@/lib/upload';
import { BucketsView } from '@/views/user/BucketsView';
import { CredentialsView } from '@/views/user/CredentialsView';
import { FilesView } from '@/views/user/FilesView';
import { RegistryView } from '@/views/user/RegistryView';
import { UserTablesView } from '@/views/user/UserTablesView';
import { UserVolumesView } from '@/views/user/UserVolumesView';
import { UserWebhooksView } from '@/views/user/UserWebhooksView';
import { SAMPLE_TABLE, USER_SESSION } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getBucketQuotaIlmSummary: vi.fn(),
    copyUserObject: vi.fn(),
    presignUserObject: vi.fn(),
    getUserTables: vi.fn(),
    getUserEndpoints: vi.fn(),
    queryUserTableItems: vi.fn(),
    putUserTableItem: vi.fn(),
    updateUserTableItem: vi.fn(),
    deleteUserTableItem: vi.fn(),
    userHybridSearchTable: vi.fn(),
    getShares: vi.fn(),
    listFiles: vi.fn(),
    renameUserFile: vi.fn(),
    getRegistry: vi.fn(),
    createUserRepository: vi.fn(),
    getUserVolumes: vi.fn(),
    getUserVolumeSnapshots: vi.fn(),
    createUserVolumeSnapshot: vi.fn(),
    restoreUserVolumeSnapshot: vi.fn(),
    getUserWebhooks: vi.fn(),
    upsertUserWebhook: vi.fn(),
    getUserWebhookDlq: vi.fn(),
    replayUserWebhookDlq: vi.fn(),
    issueUserStsCredentials: vi.fn(),
    uploadCommand: vi.fn(),
    sendUploadPart: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

describe('Share creation POSIX input', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.containerCommand).mockResolvedValue({});
  });

  it.each([
    ['1000', '1000', '0775', { uid: 1000, gid: 1000, mode: 0o775 }],
    ['0', '0', '0000', { uid: 0, gid: 0, mode: 0 }],
    ['4294967295', '4294967295', '0777', { uid: 4294967295, gid: 4294967295, mode: 0o777 }],
    ['00042', '17', '64', { uid: 42, gid: 17, mode: 0o64 }],
  ])('parses complete valid values %s / %s / %s', (uid, gid, mode, values) => {
    expect(parseSharePosix(uid, gid, mode)).toEqual({ ok: true, values });
  });

  it.each([
    '', ' ', '-1', '+1', '1.5', '1e3', '0x10', '1000x', ' 1', '1 ', '1\n',
    '4294967296', '9007199254740993', '１２',
  ])('rejects invalid decimal IDs (%j) in either field', (invalid) => {
    expect(parseSharePosix(invalid, '1000', '0775')).toEqual({ ok: false, field: 'uid' });
    expect(parseSharePosix('1000', invalid, '0775')).toEqual({ ok: false, field: 'gid' });
  });

  it.each([
    '', ' ', '-1', '+7', '0775x', '0780', '8', '7.5', '7e1', '0o775',
    ' 775', '775 ', '775\n', '1000', '1777', '777777777777777777',
  ])('rejects invalid or out-of-policy octal mode (%j)', (invalid) => {
    expect(parseSharePosix('1000', '1000', invalid)).toEqual({ ok: false, field: 'mode' });
  });

  function renderCreateDialog(locale: 'en' | 'ko' = 'en') {
    const onCreateOpenChange = vi.fn();
    const onRefresh = vi.fn().mockResolvedValue(undefined);
    wrap(
      <ShareActionDialogs
        createOpen
        onCreateOpenChange={onCreateOpenChange}
        deleteTarget={null}
        onDeleteTargetChange={vi.fn()}
        csrfToken="csrf-user"
        locale={locale}
        onRefresh={onRefresh}
      />,
    );
    const dialog = within(screen.getByRole('dialog'));
    fireEvent.change(dialog.getByPlaceholderText('team-files'), { target: { value: 'team-files' } });
    return { dialog, onCreateOpenChange, onRefresh };
  }

  it('dispatches the visible initial defaults without a separate fallback', async () => {
    const user = userEvent.setup();
    const { dialog, onCreateOpenChange, onRefresh } = renderCreateDialog();
    expect(dialog.getByLabelText('UID')).toHaveValue('1000');
    expect(dialog.getByLabelText('GID')).toHaveValue('1000');
    expect(dialog.getByLabelText('Mode')).toHaveValue('0775');
    await user.click(dialog.getByRole('button', { name: 'Create' }));
    expect(api.containerCommand).toHaveBeenCalledExactlyOnceWith(
      {
        operation: 'create', kind: 'share', name: 'team-files',
        uid: 1000, gid: 1000, mode: 0o775, read_only: false,
      },
      'csrf-user',
    );
    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
    expect(onCreateOpenChange).toHaveBeenCalledWith(false);
  });

  it.each([
    ['0', '0', '0000', { uid: 0, gid: 0, mode: 0 }],
    ['4294967295', '4294967295', '0777', { uid: 4294967295, gid: 4294967295, mode: 0o777 }],
  ])('dispatches explicit boundary values %s / %s / %s unchanged', async (uid, gid, mode, values) => {
    const user = userEvent.setup();
    const { dialog, onRefresh } = renderCreateDialog();
    fireEvent.change(dialog.getByLabelText('UID'), { target: { value: uid } });
    fireEvent.change(dialog.getByLabelText('GID'), { target: { value: gid } });
    fireEvent.change(dialog.getByLabelText('Mode'), { target: { value: mode } });
    await user.click(dialog.getByRole('button', { name: 'Create' }));
    expect(api.containerCommand).toHaveBeenCalledExactlyOnceWith(
      { operation: 'create', kind: 'share', name: 'team-files', ...values, read_only: false },
      'csrf-user',
    );
    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
  });

  it.each([
    ['UID', '', 'UID must be a decimal integer from 0 to 4294967295.'],
    ['UID', '1e3', 'UID must be a decimal integer from 0 to 4294967295.'],
    ['GID', '', 'GID must be a decimal integer from 0 to 4294967295.'],
    ['GID', '4294967296', 'GID must be a decimal integer from 0 to 4294967295.'],
    ['Mode', '', 'Mode must be an octal integer from 0000 to 0777.'],
    ['Mode', '0775junk', 'Mode must be an octal integer from 0000 to 0777.'],
    ['Mode', '1000', 'Mode must be an octal integer from 0000 to 0777.'],
  ])('shows an inline error and does not dispatch invalid %s (%j)', async (field, invalid, message) => {
    const user = userEvent.setup();
    const { dialog, onCreateOpenChange, onRefresh } = renderCreateDialog();
    const input = dialog.getByLabelText(field);
    fireEvent.change(input, { target: { value: invalid } });
    await user.click(dialog.getByRole('button', { name: 'Create' }));
    expect(dialog.getByRole('alert')).toHaveTextContent(message);
    expect(input).toHaveValue(invalid);
    expect(api.containerCommand).not.toHaveBeenCalled();
    expect(onCreateOpenChange).not.toHaveBeenCalled();
    expect(onRefresh).not.toHaveBeenCalled();
  });

  it('localizes validation errors and allows a corrected submission', async () => {
    const user = userEvent.setup();
    const { dialog, onRefresh } = renderCreateDialog('ko');
    const mode = dialog.getByLabelText('모드');
    fireEvent.change(mode, { target: { value: '0899' } });
    await user.click(dialog.getByRole('button', { name: '생성' }));
    expect(dialog.getByRole('alert')).toHaveTextContent('모드는 0000부터 0777까지의 8진수 정수여야 합니다.');
    expect(api.containerCommand).not.toHaveBeenCalled();

    fireEvent.change(mode, { target: { value: '0' } });
    await user.click(dialog.getByRole('button', { name: '생성' }));
    expect(api.containerCommand).toHaveBeenCalledExactlyOnceWith(
      { operation: 'create', kind: 'share', name: 'team-files', uid: 1000, gid: 1000, mode: 0, read_only: false },
      'csrf-user',
    );
    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('User Space 7 menus + SHA-256 upload chunking', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it('1. BucketsView: Quota/ILM summary, Copy modal, Presigned URL modal, S3 CLI snippet copy', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'weights.bin', size: 1024, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
      s3_endpoint: 'https://s3.gamja.local',
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({
      bucket: 'ml-data',
      soft_bytes: 10 * 1024 ** 3,
      hard_bytes: 20 * 1024 ** 3,
      used_bytes: 1024,
      object_count: 1,
      ilm_rules: [{ id: 'r1', prefix: 'tmp/', action: 'expire', after_days: 7, enabled: true }],
    });
    vi.mocked(api.copyUserObject).mockResolvedValue({ ok: true });
    vi.mocked(api.presignUserObject).mockResolvedValue({
      url: 'https://s3.gamja.local/ml-data/weights.bin?X-Amz-Signature=abc',
      method: 'GET',
      expires_secs: 3600,
    });

    wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    expect(await screen.findByText('weights.bin')).toBeInTheDocument();
    expect(await screen.findByText('1/1 active')).toBeInTheDocument();

    // Copy object modal
    await user.click(screen.getByRole('button', { name: 'Copy weights.bin' }));
    const copyDlg = await screen.findByRole('dialog');
    await user.click(within(copyDlg).getByRole('button', { name: 'Copy' }));
    await waitFor(() =>
      expect(api.copyUserObject).toHaveBeenCalledWith(
        expect.objectContaining({ source_bucket: 'ml-data', source_key: 'weights.bin', dest_key: 'weights.bin.copy' }),
        'csrf-user',
      ),
    );

    // Presigned URL modal
    await user.click(screen.getByRole('button', { name: 'Presign weights.bin' }));
    const presignDlg = await screen.findByRole('dialog');
    await user.click(within(presignDlg).getByRole('button', { name: 'Generate URL' }));
    await waitFor(() =>
      expect(api.presignUserObject).toHaveBeenCalledWith(
        { bucket: 'ml-data', key: 'weights.bin', method: 'GET', expires_secs: 3600 },
        'csrf-user',
      ),
    );
    expect(await within(presignDlg).findByText(/X-Amz-Signature=abc/)).toBeInTheDocument();
  });

  it('2. UserTablesView: Table item CRUD & Hybrid Search', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE], can_create: true });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [{ pk: 'doc#1', sk: 'v1', body: 'nvme latency' }],
      count: 1,
      next_cursor: null,
    });
    vi.mocked(api.putUserTableItem).mockResolvedValue({ ok: true });
    vi.mocked(api.userHybridSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: [{ key: { pk: { String: 'doc#1' } }, score: 0.9123, dense_rank: 1 }],
      plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 42, selectivity_bps: 10000 },
    });

    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('doc#1 / v1')).toBeInTheDocument();

    // Put item
    await user.click(screen.getByRole('button', { name: 'PutItem' }));
    const putDlg = await screen.findByRole('dialog');
    await user.click(within(putDlg).getByRole('button', { name: 'Save Item' }));
    await waitFor(() => expect(api.putUserTableItem).toHaveBeenCalled());

    // Hybrid Search tab
    await user.click(screen.getByRole('tab', { name: 'Vector & Hybrid' }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    await waitFor(() => expect(api.userHybridSearchTable).toHaveBeenCalled());
    expect(await screen.findByText('IvfRaBitQ4')).toBeInTheDocument();
  });

  it('3. FilesView: mount snippet & file rename', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getShares).mockResolvedValue({
      shares: [{ id: 'team-files', name: 'team-files', host: 'nfs.gamja.local', port: 2049, read_only: false }],
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.listFiles).mockResolvedValue({
      entries: [
        { name: 'report.txt', kind: 'file', size: 256, modified_unix_seconds: 1_700_000_000, mode: 0o644, uid: 1000, gid: 1000, version: 'v1', can_move: true },
      ],
    });
    vi.mocked(api.renameUserFile).mockResolvedValue({ ok: true });

    wrap(
      <FilesView
        csrfToken="csrf-user"
        locale="en"
        selectedShareId="team-files"
        onSelectShareId={vi.fn()}
      />,
    );

    expect(await screen.findByText('report.txt')).toBeInTheDocument();
    expect(screen.getByText(/sudo mount -t nfs/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Rename report.txt' }));
    const dlg = await screen.findByRole('dialog');
    const input = within(dlg).getByRole('textbox');
    await user.clear(input);
    await user.type(input, 'report-v2.txt');
    await user.click(within(dlg).getByRole('button', { name: 'Rename' }));
    await waitFor(() =>
      expect(api.renameUserFile).toHaveBeenCalledWith(
        { share: 'team-files', path: 'report.txt', target: 'report-v2.txt', version: 'v1' },
        'csrf-user',
      ),
    );
  });

  it('4. RegistryView: create repository & docker CLI snippets', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getRegistry)
      .mockResolvedValueOnce({
        configured: true,
        can_create: true,
        endpoint: 'https://reg.gamja.local',
        items: ['ml/inference'],
      })
      .mockResolvedValue({
        configured: true,
        can_create: true,
        endpoint: 'https://reg.gamja.local',
        items: [{ reference: 'v1.0', digest: 'sha256:abc', media_type: 'application/vnd.oci.image.manifest.v1+json', manifest_bytes: 512 }],
      });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.createUserRepository).mockResolvedValue({ ok: true });

    const { rerender } = wrap(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo={null}
        onSelectRepo={vi.fn()}
      />,
    );

    expect(await screen.findByText('ml/inference')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'New repository' }));
    const dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('org/app-service'), 'ml/trainer');
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(api.createUserRepository).toHaveBeenCalledWith('ml/trainer', 'csrf-user'));

    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <RegistryView
            csrfToken="csrf-user"
            locale="en"
            selectedRepo="ml/inference"
            onSelectRepo={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );
    expect(await screen.findByText(/docker pull 'reg\.gamja\.local\/ml\/inference:v1\.0'/)).toBeInTheDocument();
  });

  it('5. UserVolumesView: COW snapshot create/restore & K8s YAML copy', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    vi.mocked(api.getUserVolumes).mockResolvedValue({
      volumes: [
        { id: 'vol-a', pvc_name: 'pg-data', namespace: 'prod', capacity_bytes: 50 * 1024 ** 3, tier: 'hot', mount_state: 'mounted', attached_node: 'node-1' },
      ],
    });
    vi.mocked(api.getUserVolumeSnapshots).mockResolvedValue({
      snapshots: [{ snap_id: 'snap-001', volume_id: 'vol-a', name: 'daily', size_bytes: 10 * 1024 ** 3, created_at_ms: 1_700_000_000_000 }],
    });
    vi.mocked(api.createUserVolumeSnapshot).mockResolvedValue({ snap_id: 'snap-002', volume_id: 'vol-a', name: 'pre-mig' });

    wrap(
      <UserVolumesView
        csrfToken="csrf-user"
        locale="en"
        selectedVolumeId="vol-a"
        onSelectVolumeId={vi.fn()}
      />,
    );

    expect(await screen.findByText('snap-001')).toBeInTheDocument();
    expect(screen.getByText(/provisioner: block\.csi\.gamja\.io/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Create COW Snapshot' }));
    const dlg = await screen.findByRole('dialog');
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(api.createUserVolumeSnapshot).toHaveBeenCalledWith('vol-a', expect.any(String), 'csrf-user'));

    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyButtons[0]);
    expect(writeTextSpy).toHaveBeenCalledWith(expect.stringContaining('kind: StorageClass'));
  });

  it('6. UserWebhooksView: create webhook & DLQ replay', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserWebhooks).mockResolvedValue({ hooks: [] });
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({
      entries: [{ entry_id: 'udlq-1', hook_id: 'my-hook', attempts: 2, last_error: 'timeout', event: { type: 'object.created' } }],
    });
    vi.mocked(api.upsertUserWebhook).mockResolvedValue({
      id: 'my-hook',
      name: 'My Hook',
      preset: 'webhook',
      url: 'https://hooks.example.com/events',
      enabled: true,
      dedup_window_secs: 30,
      filter: { event_types: ['object.created'], min_severity: 'info', subjects: [] },
    });
    vi.mocked(api.replayUserWebhookDlq).mockResolvedValue({ ok: true });

    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const sheet = await screen.findByRole('dialog');
    await user.type(within(sheet).getByPlaceholderText('rag-ingest-hook'), 'my-hook');
    await user.type(within(sheet).getByPlaceholderText('RAG Pipeline Trigger'), 'My Hook');
    await user.type(within(sheet).getByPlaceholderText('https://hooks.example.com/events'), 'https://hooks.example.com/events');
    await user.click(within(sheet).getByRole('button', { name: 'Save Webhook' }));
    await waitFor(() => expect(api.upsertUserWebhook).toHaveBeenCalled());

    await user.click(screen.getByRole('tab', { name: 'DLQ' }));
    await user.click(await screen.findByRole('button', { name: 'Replay' }));
    await waitFor(() => expect(api.replayUserWebhookDlq).toHaveBeenCalledWith('udlq-1', 'csrf-user'));
  });

  it('7. CredentialsView: STS credential issuance & endpoint copy', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({
      s3: 'https://s3.gamja.local',
      table: 'https://table.gamja.local',
      registry: 'https://reg.gamja.local',
      webdav: 'https://dav.gamja.local',
      nfs: 'nfs://nfs.gamja.local:2049',
    });
    vi.mocked(api.issueUserStsCredentials).mockResolvedValue({
      access_key_id: 'GJAS1234',
      secret_access_key: 'sec-xyz',
      session_token: 'tok-abc',
      expiration: 1_900_000_000,
      scope: 'all',
    });

    wrap(<CredentialsView session={USER_SESSION} locale="en" />);

    expect(await screen.findByText('https://s3.gamja.local')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Issue STS credentials' }));
    await waitFor(() =>
      expect(api.issueUserStsCredentials).toHaveBeenCalledWith(
        { scope: 'all', duration_secs: 3600 },
        'csrf-user-token',
      ),
    );
    expect(await screen.findByText(/GJAS1234/)).toBeInTheDocument();

    const copyBtns = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyBtns[0]);
    expect(writeTextSpy).toHaveBeenCalledWith('https://s3.gamja.local');
  });

  it('8. lib/upload.ts: computes SHA-256 chunk hashes & drives resumableUpload', async () => {
    const payload = new Uint8Array(1_200_000);
    payload.fill(65);
    const file = new File([payload], 'weights.bin', { type: 'application/octet-stream', lastModified: 1700000000 });

    const digest = await hashRange(file, 0, file.size);
    expect(digest).toHaveLength(32);

    const fp = await computeSourceFingerprint(file);
    expect(fp.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(fp.size).toBe(1_200_000);

    vi.mocked(api.uploadCommand)
      .mockResolvedValueOnce({
        session: {
          id: 'up-1',
          path: 'weights.bin',
          status: 'active',
          part_bytes: 1024 * 1024,
          expires_at: 1_900_000_000,
          source: fp,
        },
        parts: [],
        next_part: null,
      })
      .mockResolvedValueOnce({
        session: {
          id: 'up-1',
          path: 'weights.bin',
          status: 'active',
          part_bytes: 1024 * 1024,
          expires_at: 1_900_000_000,
          source: fp,
        },
        parts: [],
        next_part: null,
      })
      .mockResolvedValueOnce({
        session: {
          id: 'up-1',
          path: 'weights.bin',
          status: 'completing',
          part_bytes: 1024 * 1024,
          expires_at: 1_900_000_000,
          source: fp,
        },
        parts: [],
        next_part: null,
      })
      .mockResolvedValueOnce({
        session: {
          id: 'up-1',
          path: 'weights.bin',
          status: 'done',
          part_bytes: 1024 * 1024,
          expires_at: 1_900_000_000,
          source: fp,
        },
        parts: [],
        next_part: null,
      });
    vi.mocked(api.sendUploadPart).mockResolvedValue({ ok: true });

    const doneSess = await resumableUpload(
      { csrf: 'csrf-user', kind: 'objects', share: 'ml-data', path: 'weights.bin' },
      file,
    );
    expect(doneSess.id).toBe('up-1');
    expect(api.sendUploadPart).toHaveBeenCalledTimes(2);
    expect(api.uploadCommand).toHaveBeenCalledWith(
      expect.anything(),
      'complete',
      expect.objectContaining({ id: 'up-1', sha256: expect.any(String) }),
      expect.anything(),
    );
  });
});
