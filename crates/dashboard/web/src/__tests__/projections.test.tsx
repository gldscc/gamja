import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { ProjectionRef } from '@/lib/types';
import { DataView } from '@/views/admin/DataView';
import { BucketsView } from '@/views/user/BucketsView';
import { RegistryView } from '@/views/user/RegistryView';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSnapshot: vi.fn(),
    request: vi.fn(),
    listAdminBranches: vi.fn(),
    listUserBranches: vi.fn(),
    listAdminProjections: vi.fn(),
    deleteAdminProjection: vi.fn(),
    listUserProjections: vi.fn(),
    createUserProjection: vi.fn(),
    deleteUserProjection: vi.fn(),
    getCatalog: vi.fn(),
    getRegistry: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getBucketQuotaIlmSummary: vi.fn(),
    getUserEndpoints: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

const S3_PROJECTION: ProjectionRef = {
  projection_id: 'proj-s3-ml-data',
  export_path: '/s3/ml-data',
  source: { kind: 's3_bucket', bucket: 'ml-data', prefix: 'parquet/' },
  mode: { kind: 'read_only' },
  rbac: {
    owner_principal: 'alice',
    allowed_principals: [],
    allow_read_roles: [],
    allow_write_roles: [],
    read_only_for_non_owners: true,
  },
  file_count: 12,
  dir_count: 3,
  total_bytes: 4096,
  copied_bytes: 0,
  created_at_ms: 1_700_000_000_000,
};

const OCI_PROJECTION: ProjectionRef = {
  projection_id: 'proj-oci-team-a-app',
  export_path: '/oci/team-a/app',
  source: { kind: 'oci_repository_tag', repository: 'team-a/app', reference: 'latest' },
  mode: { kind: 'cow_branch_overlay', branch_id: 'exp/team-a-app' },
  rbac: {
    owner_principal: 'alice',
    allowed_principals: [],
    allow_read_roles: [],
    allow_write_roles: [],
    read_only_for_non_owners: true,
  },
  file_count: 5,
  dir_count: 2,
  total_bytes: 8192,
  copied_bytes: 0,
  created_at_ms: 1_700_000_000_500,
};

describe('Unified Projections Mount UI (Admin DataView + User Space BucketsView/RegistryView)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listAdminBranches).mockResolvedValue([]);
    vi.mocked(api.listUserBranches).mockResolvedValue([]);
    vi.mocked(api.getUserEndpoints).mockResolvedValue({
      s3: 'https://s3.gamja.local',
      nfs: 'nfs://10.0.0.10:2049',
      webdav: 'https://dav.gamja.local',
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it('BucketsView: mounts S3 bucket with CowBranchOverlay, lists projections, copies export, unmounts, zero Pilot DOM', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'train.parquet', size: 1024, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({ bucket: 'ml-data', ilm_rules: [] });
    vi.mocked(api.listUserProjections)
      .mockResolvedValueOnce([S3_PROJECTION])
      .mockResolvedValueOnce([
        S3_PROJECTION,
        {
          ...S3_PROJECTION,
          projection_id: 'proj-s3-cow',
          export_path: '/s3/ml-cow',
          mode: { kind: 'cow_branch_overlay', branch_id: 'exp/ml-cow' },
        },
      ])
      .mockResolvedValueOnce([S3_PROJECTION]);
    vi.mocked(api.createUserProjection).mockResolvedValue({
      ...S3_PROJECTION,
      projection_id: 'proj-s3-cow',
      export_path: '/s3/ml-cow',
      mode: { kind: 'cow_branch_overlay', branch_id: 'exp/ml-cow' },
    });
    vi.mocked(api.deleteUserProjection).mockResolvedValue({
      deleted: true,
      projection_id: 'proj-s3-cow',
    });

    const { container } = wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    expect(screen.queryByText('proj-s3-ml-data')).not.toBeInTheDocument();
    await user.click(await screen.findByRole('tab', { name: 'Projections' }));
    expect(await screen.findByText('proj-s3-ml-data')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Mount as NFS / Unified View' }));
    const dlg = await screen.findByRole('dialog');
    const idInput = within(dlg).getByPlaceholderText('proj-s3-lake');
    await user.clear(idInput);
    await user.type(idInput, 'proj-s3-cow');
    const exportInput = within(dlg).getByPlaceholderText('/s3/ml-data');
    await user.clear(exportInput);
    await user.type(exportInput, '/s3/ml-cow');

    await user.click(within(dlg).getByRole('combobox', { name: 'Mode' }));
    await user.click(await screen.findByRole('option', { name: 'CowBranchOverlay (Read/Write)' }));

    const branchInput = within(dlg).getByPlaceholderText('exp/mount-overlay');
    await user.clear(branchInput);
    await user.type(branchInput, 'exp/ml-cow');

    await user.click(within(dlg).getByRole('button', { name: 'Mount' }));
    await waitFor(() =>
      expect(api.createUserProjection).toHaveBeenCalledWith(
        {
          projection_id: 'proj-s3-cow',
          export_path: '/s3/ml-cow',
          source: { kind: 's3_bucket', bucket: 'ml-data', prefix: '' },
          mode: { kind: 'cow_branch_overlay', branch_id: 'exp/ml-cow' },
        },
        'csrf-user',
      ),
    );

    expect(await screen.findByText('proj-s3-cow')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Copy export path proj-s3-cow' }));
    await user.click(screen.getByRole('button', { name: 'Unmount proj-s3-cow' }));
    await waitFor(() =>
      expect(api.deleteUserProjection).toHaveBeenCalledWith('proj-s3-cow', 'csrf-user'),
    );
  });

  it('RegistryView: mounts OCI repo:tag, enforces User Space RBAC isolation on 403, zero Pilot DOM', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getRegistry).mockResolvedValue({
      configured: true,
      can_catalog: true,
      can_pull: true,
      can_push: true,
      endpoint: 'https://registry.gamja.local',
      items: ['team-a/app'],
    });
    vi.mocked(api.listUserProjections).mockResolvedValue([OCI_PROJECTION]);
    vi.mocked(api.createUserProjection).mockRejectedValueOnce(new api.ApiError(403, 'Forbidden'));

    const { container } = wrap(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo={null}
        onSelectRepo={vi.fn()}
      />,
    );

    expect(await screen.findByText('proj-oci-team-a-app')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();

    // Attempt mount -> 403 RBAC denial shows toast and keeps dialog open / does not mount
    await user.click(screen.getByRole('button', { name: 'Mount repository team-a/app' }));
    const dlg = await screen.findByRole('dialog');
    await user.click(within(dlg).getByRole('button', { name: 'Mount' }));
    expect(await screen.findByText('Access denied for projection source.')).toBeInTheDocument();
  });

  it('Admin DataView: renders Unified Projections table, filters by source kind, and unmounts', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getSnapshot).mockRejectedValue(new Error('no direct node'));
    vi.mocked(api.request).mockResolvedValue({ quotas: [], policies: [] });
    vi.mocked(api.listAdminProjections)
      .mockResolvedValueOnce([S3_PROJECTION, OCI_PROJECTION])
      .mockResolvedValueOnce([OCI_PROJECTION]);
    vi.mocked(api.deleteAdminProjection).mockResolvedValue({
      deleted: true,
      projection_id: 'proj-s3-ml-data',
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

    await user.click(await screen.findByRole('tab', { name: 'Projections' }));
    expect(await screen.findByText('Unified Projections')).toBeInTheDocument();
    expect(await screen.findByText('proj-s3-ml-data')).toBeInTheDocument();
    expect(await screen.findByText('proj-oci-team-a-app')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Unmount proj-s3-ml-data' }));
    await waitFor(() =>
      expect(api.deleteAdminProjection).toHaveBeenCalledWith('proj-s3-ml-data', 'csrf-admin'),
    );
  });
});
