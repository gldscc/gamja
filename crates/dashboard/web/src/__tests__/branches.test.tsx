import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { BranchPanel } from '@/components/admin/BranchPanel';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { BranchRef, MergeReport } from '@/lib/types';
import { DataView } from '@/views/admin/DataView';
import { BucketsView } from '@/views/user/BucketsView';
import { UserTablesView } from '@/views/user/UserTablesView';
import { FULL_CLUSTER_SNAPSHOT, SAMPLE_TABLE, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSnapshot: vi.fn(),
    request: vi.fn(),
    listAdminBranches: vi.fn(),
    createAdminBranch: vi.fn(),
    diffAdminBranches: vi.fn(),
    mergeAdminBranch: vi.fn(),
    deleteAdminBranch: vi.fn(),
    listUserBranches: vi.fn(),
    createUserBranch: vi.fn(),
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getBucketQuotaIlmSummary: vi.fn(),
    getUserTables: vi.fn(),
    getUserEndpoints: vi.fn(),
    queryUserTableItems: vi.fn(),
    putUserTableItem: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

const SAMPLE_BRANCH: BranchRef = {
  branch_id: 'exp/rag-v2',
  parent_branch: null,
  scope: { kind: 'table', target: 'docs_rag' },
  base_generation: 7,
  base_timestamp_ms: 1_700_000_000_000,
  created_at_ms: 1_700_000_000_000,
  overlay_key_count: 3,
  status: 'active',
};

const CONFLICT_REPORT: MergeReport = {
  source_branch: SAMPLE_BRANCH.branch_id,
  target_branch: 'main',
  strategy: 'fail_on_conflict',
  merged_keys: 0,
  deleted_keys: 0,
  overwritten_keys: 0,
  conflicts: [
    {
      key_hex: '646f632331',
      source_kind: 'modified',
      source_size: 128,
      target_size: 64,
      reason: 'Target key changed since branch base generation',
    },
    {
      key_hex: '646f632332',
      source_kind: 'deleted',
      source_size: null,
      target_size: 0,
      reason: 'Target key was added after the branch base generation',
    },
  ],
  merged_at_ms: 1_700_000_001_000,
};

describe('Admin branch merge outcomes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it.each([
    ['omitted', CONFLICT_REPORT],
    ['null', { ...CONFLICT_REPORT, committed_generation: null }],
  ] as const)('retries a conflict report with %s generation until committed', async (_, report) => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches)
      .mockResolvedValueOnce([SAMPLE_BRANCH])
      .mockResolvedValueOnce([{ ...SAMPLE_BRANCH, status: 'merged' }]);
    vi.mocked(api.mergeAdminBranch)
      .mockResolvedValueOnce(report)
      .mockResolvedValueOnce({
        ...CONFLICT_REPORT,
        strategy: 'source_wins',
        merged_keys: 1,
        deleted_keys: 1,
        overwritten_keys: 2,
        conflicts: [],
        committed_generation: 0,
      });

    wrap(<BranchPanel csrfToken="csrf-admin" />);
    await user.click(await screen.findByRole('button', { name: 'Merge' }));
    const dialog = screen.getByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Merge' });
    await user.click(submit);

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'Merge of exp/rag-v2 into main was not committed',
    );
    const region = within(dialog).getByRole('region', { name: 'Merge conflicts (2)' });
    const conflicts = within(region).getByRole('table');
    const modified = within(conflicts).getByRole('row', { name: /646f632331/ });
    expect(within(modified).getAllByRole('cell').map((cell) => cell.textContent)).toEqual([
      '646f632331',
      'modified',
      '128',
      '64',
      'Target key changed since branch base generation',
    ]);
    const deleted = within(conflicts).getByRole('row', { name: /646f632332/ });
    expect(within(deleted).getAllByRole('cell').map((cell) => cell.textContent)).toEqual([
      '646f632332',
      'deleted',
      '-',
      '0',
      'Target key was added after the branch base generation',
    ]);
    expect(screen.queryByText('Merged exp/rag-v2 into main')).not.toBeInTheDocument();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(1);
    expect(api.mergeAdminBranch).toHaveBeenNthCalledWith(
      1,
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', strategy: 'fail_on_conflict' },
      'csrf-admin',
    );
    expect(submit).toBeEnabled();

    await user.click(within(dialog).getByRole('combobox', { name: 'Merge strategy' }));
    await user.click(await screen.findByRole('option', { name: 'source_wins' }));
    await user.click(submit);

    expect(api.mergeAdminBranch).toHaveBeenNthCalledWith(
      2,
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', strategy: 'source_wins' },
      'csrf-admin',
    );
    expect(await screen.findByText('Merged exp/rag-v2 into main')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.listAdminBranches).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('button', { name: 'Merge' })).not.toBeInTheDocument();
  });

  it('clears reported conflicts when changing target or reopening the dialog', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches).mockResolvedValue([
      SAMPLE_BRANCH,
      { ...SAMPLE_BRANCH, branch_id: 'exp/other' },
    ]);
    vi.mocked(api.mergeAdminBranch).mockResolvedValue(CONFLICT_REPORT);
    wrap(<BranchPanel csrfToken="csrf-admin" />);

    const branchRow = await screen.findByRole('row', { name: /exp\/rag-v2/ });
    const merge = within(branchRow).getByRole('button', { name: 'Merge' });
    await user.click(merge);
    let dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Merge' }));
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();

    await user.click(within(dialog).getByRole('combobox', { name: 'Merge target branch' }));
    await user.click(await screen.findByRole('option', { name: 'exp/other' }));
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(dialog).queryByRole('table')).not.toBeInTheDocument();

    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await user.click(merge);
    dialog = screen.getByRole('dialog');
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(dialog).getByRole('combobox', { name: 'Merge target branch' })).toHaveTextContent(
      'main',
    );
  });

  it('keeps the dialog actionable after a merge request fails without retaining old conflicts', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH]);
    vi.mocked(api.mergeAdminBranch)
      .mockResolvedValueOnce(CONFLICT_REPORT)
      .mockRejectedValueOnce(new Error('merge request failed'));
    wrap(<BranchPanel csrfToken="csrf-admin" />);

    await user.click(await screen.findByRole('button', { name: 'Merge' }));
    const dialog = screen.getByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Merge' });
    await user.click(submit);
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();

    await user.click(submit);
    expect(await screen.findByText('Merge failed')).toBeInTheDocument();
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    expect(submit).toBeEnabled();
    expect(screen.queryByText('Merged exp/rag-v2 into main')).not.toBeInTheDocument();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(1);
  });

  it('does not attach an in-flight conflict to a reopened merge dialog', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH]);
    let resolveReport!: (report: MergeReport) => void;
    vi.mocked(api.mergeAdminBranch).mockImplementationOnce(
      () =>
        new Promise<MergeReport>((resolve) => {
          resolveReport = resolve;
        }),
    );
    wrap(<BranchPanel csrfToken="csrf-admin" />);
    const merge = await screen.findByRole('button', { name: 'Merge' });
    await user.click(merge);
    const firstDialog = screen.getByRole('dialog');
    await user.click(within(firstDialog).getByRole('button', { name: 'Merge' }));
    expect(within(firstDialog).getByRole('combobox', { name: 'Merge target branch' })).toBeDisabled();
    await user.click(within(firstDialog).getByRole('button', { name: 'Cancel' }));
    await user.click(merge);

    const reopened = screen.getByRole('dialog');
    await act(async () => resolveReport(CONFLICT_REPORT));
    expect(within(reopened).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(reopened).getByRole('button', { name: 'Merge' })).toBeEnabled();
    expect(screen.queryByText('Merged exp/rag-v2 into main')).not.toBeInTheDocument();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(1);
  });
});

describe('Console Branch & Time-Travel UI (Admin DataView + User Space)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('Admin DataView: lists branches, creates branch, inspects diff, and merges', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getSnapshot).mockRejectedValue(new Error('no direct node'));
    vi.mocked(api.request).mockResolvedValue({ quotas: [], policies: [] });
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH]);
    vi.mocked(api.createAdminBranch).mockResolvedValue({
      ...SAMPLE_BRANCH,
      branch_id: 'exp/ab-test',
    });
    vi.mocked(api.diffAdminBranches).mockResolvedValue({
      source_branch: 'exp/rag-v2',
      target_branch: 'main',
      entries: [{ key_hex: '646f632331', kind: 'modified', source_size: 128, target_size: 64 }],
    });
    vi.mocked(api.mergeAdminBranch).mockResolvedValue({
      source_branch: 'exp/rag-v2',
      target_branch: 'main',
      strategy: 'fail_on_conflict',
      merged_keys: 3,
      deleted_keys: 0,
      overwritten_keys: 0,
      conflicts: [],
      committed_generation: 8,
      merged_at_ms: 1_700_000_001_000,
    });

    wrap(
      <DataView
        snapshot={FULL_CLUSTER_SNAPSHOT}
        telemetry={null}
        csrfToken="csrf-admin"
        onOpenDetail={vi.fn()}
        onTriggerAdminOp={vi.fn()}
        onRefresh={vi.fn()}
        telemetrySync={LIVE_SYNC}
        onNavigate={vi.fn()}
      />,
    );

    await user.click(await screen.findByRole('tab', { name: 'Branches' }));
    expect(await screen.findByText('Data Branches (COW)')).toBeInTheDocument();
    expect(await screen.findByText('exp/rag-v2')).toBeInTheDocument();

    // Create branch dialog
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const createDlg = await screen.findByRole('dialog');
    await user.type(within(createDlg).getByPlaceholderText('exp/rag-v2'), 'exp/ab-test');
    await user.type(within(createDlg).getByPlaceholderText('docs_rag'), 'docs_rag');
    await user.click(within(createDlg).getByRole('button', { name: 'Create' }));
    await waitFor(() =>
      expect(api.createAdminBranch).toHaveBeenCalledWith(
        expect.objectContaining({
          branch_id: 'exp/ab-test',
          scope: { kind: 'table', target: 'docs_rag' },
        }),
        'csrf-admin',
      ),
    );

    // Diff dialog
    await user.click(screen.getByRole('button', { name: 'Diff' }));
    const diffDlg = await screen.findByRole('dialog');
    expect(await within(diffDlg).findByText('646f632331')).toBeInTheDocument();
    await user.click(within(diffDlg).getAllByRole('button', { name: 'Close' })[0]);

    // Merge dialog
    await user.click(screen.getByRole('button', { name: 'Merge' }));
    const mergeDlg = await screen.findByRole('dialog');
    await user.click(within(mergeDlg).getByRole('button', { name: 'Merge' }));
    await waitFor(() =>
      expect(api.mergeAdminBranch).toHaveBeenCalledWith(
        {
          source_branch: 'exp/rag-v2',
          target_branch: 'main',
          strategy: 'fail_on_conflict',
        },
        'csrf-admin',
      ),
    );
    expect(await screen.findByText('Merged exp/rag-v2 into main')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.listAdminBranches).toHaveBeenCalledTimes(3);
  });

  it('User BucketsView: branch selector, As-Of filter, + New branch dialog, zero Pilot DOM', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'weights.bin', size: 512, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({
      bucket: 'ml-data',
      ilm_rules: [],
    });
    vi.mocked(api.listUserBranches).mockResolvedValue([
      {
        ...SAMPLE_BRANCH,
        branch_id: 'exp/weights-v2',
        scope: { kind: 'bucket', target: 'ml-data' },
      },
    ]);
    vi.mocked(api.createUserBranch).mockResolvedValue({
      ...SAMPLE_BRANCH,
      branch_id: 'exp/weights-v3',
      scope: { kind: 'bucket', target: 'ml-data' },
    });

    const { container } = wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    expect(await screen.findByText('weights.bin')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();
    expect(screen.queryByText('AI Ops pilot')).not.toBeInTheDocument();

    // Switch branch using Radix Select
    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    await user.click(await screen.findByRole('option', { name: 'exp/weights-v2' }));
    await waitFor(() =>
      expect(api.getCatalog).toHaveBeenCalledWith(
        expect.objectContaining({ bucket: 'ml-data' }),
        expect.objectContaining({ csrf: 'csrf-user', branchName: 'exp/weights-v2' }),
      ),
    );

    // As-Of timestamp filter
    const asOfInput = screen.getByLabelText('As-Of timestamp ms');
    await user.type(asOfInput, '1700000000500');
    await waitFor(() =>
      expect(api.getCatalog).toHaveBeenCalledWith(
        expect.objectContaining({ bucket: 'ml-data' }),
        expect.objectContaining({
          csrf: 'csrf-user',
          branchName: 'exp/weights-v2',
          asOfMs: 1700000000500,
        }),
      ),
    );

    // + New branch dialog
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('exp/feature-1'), 'exp/weights-v3');
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));
    await waitFor(() =>
      expect(api.createUserBranch).toHaveBeenCalledWith(
        expect.objectContaining({
          branch_id: 'exp/weights-v3',
          scope: { kind: 'bucket', target: 'ml-data' },
        }),
        'csrf-user',
      ),
    );
  });

  it('User UserTablesView: branch selector + As-Of filter propagates branchName to table queries', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE], can_create: true });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [{ pk: 'doc#1', sk: 'v1' }],
      count: 1,
      next_cursor: null,
    });
    vi.mocked(api.listUserBranches).mockResolvedValue([SAMPLE_BRANCH]);
    vi.mocked(api.createUserBranch).mockResolvedValue({
      ...SAMPLE_BRANCH,
      branch_id: 'exp/rag-v3',
    });

    const { container } = wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('doc#1 / v1')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();

    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    await user.click(await screen.findByRole('option', { name: 'exp/rag-v2' }));
    await waitFor(() =>
      expect(api.queryUserTableItems).toHaveBeenCalledWith(
        'docs_rag',
        expect.objectContaining({ mode: 'scan' }),
        'csrf-user',
        expect.objectContaining({ branchName: 'exp/rag-v2' }),
      ),
    );
  });
});
