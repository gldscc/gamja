import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ShieldSection } from '@/components/admin/ShieldSection';
import {
  DEFAULT_SHIELD_POLICY,
  SHIELD_LOCAL_ACK_TIMEOUT_MS,
  buildShieldLocalAcknowledgement,
  normalizeShieldPolicy,
  parseExemptList,
} from '@/components/admin/shield/shieldTypes';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import {
  buildAutoRagPolicyPayload,
  createInitialAutoRagForm,
  filterAutoRagPolicies,
} from '@/components/shared/auto-rag/autoRagForm';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AutoRagStatusReply, QuarantinedPrincipal, WormLockRecord } from '@/lib/types';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    listAdminAutoRag: vi.fn(),
    upsertAdminAutoRag: vi.fn(),
    deleteAdminAutoRag: vi.fn(),
    replayAdminAutoRagDlq: vi.fn(),
    listUserAutoRag: vi.fn(),
    upsertUserAutoRag: vi.fn(),
    deleteUserAutoRag: vi.fn(),
    replayUserAutoRagDlq: vi.fn(),
    getShieldStatus: vi.fn(),
    updateShieldPolicy: vi.fn(),
    restoreShieldWorm: vi.fn(),
    unquarantineShieldPrincipal: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(ui, {
    wrapper: ({ children }) => (
      <TooltipProvider>
        <NotificationProvider>{children}</NotificationProvider>
      </TooltipProvider>
    ),
  });
}

function makeAutoRagItem(
  policyId: string,
  bucket: string,
  hybrid: boolean,
  dlqCount = 0,
): AutoRagStatusReply {
  return {
    policy: {
      policy_id: policyId,
      source_bucket: bucket,
      prefix_filter: 'docs/',
      target_table: `${policyId.replace(/-/g, '_')}_tbl`,
      sparse_index_name: 'rag_bm25',
      vector_index_name: hybrid ? 'rag_vec' : null,
      chunk_tokens: 512,
      chunk_overlap: 64,
      sparse_bm25: true,
      dense_embed: hybrid
        ? {
            endpoint_url: 'https://embed.example.com/v1/embeddings',
            model: 'text-embedding-3-small',
            dimensions: 1536,
            allow_local_loopback: false,
          }
        : null,
      max_object_bytes: 16_777_216,
      enabled: true,
      created_at_ms: 1_700_000_000_000,
      updated_at_ms: 1_700_000_000_000,
    },
    stats: {
      policy_id: policyId,
      indexed_objects: 2,
      indexed_chunks: 10,
      skipped_unchanged_chunks: 4,
      deleted_objects: 0,
      failed_events: dlqCount,
      dlq_count: dlqCount,
      last_sync_ms: 1_700_000_000_000,
      last_error: dlqCount > 0 ? 'embed timeout' : null,
    },
    dlq_entries: [],
  };
}

describe('AutoRagPanel & autoRagForm helpers', () => {
  const bucketLoadCall = (bucket: string) => [bucket, { signal: expect.any(AbortSignal) }];

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listAdminAutoRag).mockResolvedValue([]);
    vi.mocked(api.listUserAutoRag).mockResolvedValue([]);
  });

  it('autoRagForm sanitizes bucket defaults, clamps numeric fields, and filters by bucket and mode', () => {
    const form = createInitialAutoRagForm('team.ml/docs!', []);
    expect(form.policyId).toBe('rag-team-ml-docs');
    expect(form.targetTable).toBe('team_ml_docs_rag');
    expect(form.sourceBucket).toBe('team.ml/docs!');

    const fallbackForm = createInitialAutoRagForm(null, []);
    expect(fallbackForm.policyId).toBe('docs-rag');
    expect(fallbackForm.targetTable).toBe('rag_chunks');

    const bm25Payload = buildAutoRagPolicyPayload({
      ...form,
      chunkTokens: '4',
      chunkOverlap: '-10',
      ragMode: 'bm25',
    });
    expect(bm25Payload.chunk_tokens).toBe(16);
    expect(bm25Payload.chunk_overlap).toBe(0);
    expect(bm25Payload.dense_embed).toBeNull();

    const hybridPayload = buildAutoRagPolicyPayload({
      ...form,
      ragMode: 'hybrid',
      embedUrl: '  http://127.0.0.1:8080/v1/embeddings  ',
      embedModel: '  bge-small  ',
      embedDims: '0',
      embedKey: '   ',
      allowLoopback: true,
    });
    expect(hybridPayload.dense_embed).toEqual({
      endpoint_url: 'http://127.0.0.1:8080/v1/embeddings',
      model: 'bge-small',
      dimensions: 1536,
      allow_local_loopback: true,
    });

    const policies = [
      makeAutoRagItem('p1', 'b1', false),
      makeAutoRagItem('p2', 'b1', true),
      makeAutoRagItem('p3', 'b2', true),
    ];
    expect(filterAutoRagPolicies(policies, 'b1', 'all').map((p) => p.policy.policy_id)).toEqual([
      'p1',
      'p2',
    ]);
    expect(filterAutoRagPolicies(policies, 'b1', 'bm25').map((p) => p.policy.policy_id)).toEqual([
      'p1',
    ]);
    expect(filterAutoRagPolicies(policies, null, 'hybrid').map((p) => p.policy.policy_id)).toEqual([
      'p2',
      'p3',
    ]);
  });

  it.each([' docs/', 'docs/ ', 'docs and notes/', '  ', '\u00a0docs/\u3000', ''])(
    'serializes literal prefix %j while continuing to trim identifiers',
    (prefixFilter) => {
      const payload = buildAutoRagPolicyPayload({
        ...createInitialAutoRagForm('knowledge-base', []),
        policyId: ' docs-bm25 ',
        sourceBucket: ' knowledge-base ',
        targetTable: ' rag_chunks ',
        prefixFilter,
      });
      expect(payload.prefix_filter).toBe(prefixFilter);
      expect(JSON.parse(JSON.stringify(payload))).toMatchObject({
        policy_id: 'docs-bm25',
        source_bucket: 'knowledge-base',
        target_table: 'rag_chunks',
        prefix_filter: prefixFilter,
      });
    },
  );

  it('rejects control characters in the prefix without rewriting them, then saves corrected text', async () => {
    const user = userEvent.setup();
    vi.mocked(api.upsertAdminAutoRag).mockResolvedValueOnce(
      makeAutoRagItem('rag-knowledge-base', 'knowledge-base', false),
    );
    wrap(<AutoRagPanel scope="admin" csrfToken="csrf-admin" defaultBucket="knowledge-base" />);

    await user.click(await screen.findByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');
    const prefix = within(dialog).getByRole('textbox', { name: 'Prefix Filter' });
    const save = within(dialog).getByRole('button', { name: 'Save Policy' });

    await user.click(prefix);
    await user.paste('docs/\nnotes');
    expect(prefix).toHaveValue('docs/\nnotes');
    expect(prefix).toHaveAttribute('aria-invalid', 'true');
    expect(within(dialog).getByRole('alert')).toHaveTextContent(/control characters/);
    expect(save).toBeDisabled();
    await user.click(save);
    expect(api.upsertAdminAutoRag).not.toHaveBeenCalled();

    for (const invalid of [
      '\tdocs/',
      'docs/\t',
      'docs/\u0000notes',
      'docs/\u007f',
      'docs/\u0085',
    ]) {
      fireEvent.change(prefix, { target: { value: invalid } });
      expect(prefix).toHaveValue(invalid);
      expect(prefix).toHaveAttribute('aria-invalid', 'true');
      expect(within(dialog).getByRole('alert')).toHaveTextContent(/control characters/);
      expect(save).toBeDisabled();
    }

    // A direct form submit must not bypass the prefix validation either.
    const form = prefix.closest('form');
    expect(form).not.toBeNull();
    if (!form) throw new Error('Missing policy form');
    fireEvent.submit(form);
    expect(api.upsertAdminAutoRag).not.toHaveBeenCalled();

    fireEvent.change(prefix, { target: { value: ' docs/ ' } });
    expect(prefix).toHaveAttribute('aria-invalid', 'false');
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    expect(save).toBeEnabled();
    await user.click(save);
    await waitFor(() =>
      expect(api.upsertAdminAutoRag).toHaveBeenCalledWith(
        expect.objectContaining({ prefix_filter: ' docs/ ' }),
        'csrf-admin',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('creates Hybrid policy with dense embed fields and maps 403/500 save errors without closing sheet', async () => {
    const user = userEvent.setup();
    vi.mocked(api.upsertAdminAutoRag)
      .mockRejectedValueOnce(new api.ApiError(403))
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce(makeAutoRagItem('kb-hybrid', 'ml-data', true));

    wrap(
      <AutoRagPanel
        scope="admin"
        csrfToken="csrf-admin"
        defaultBucket="ml-data"
        availableBuckets={['ml-data']}
      />,
    );

    await user.click(await screen.findByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');

    // Switch mode inside sheet to Hybrid
    await user.click(within(dialog).getByRole('combobox', { name: 'Indexing Mode' }));
    await user.click(await screen.findByRole('option', { name: 'Hybrid (BM25 + Vector)' }));

    // Dense embed inputs appear
    await user.type(
      within(dialog).getByPlaceholderText('https://api.example.com/v1/embeddings'),
      'http://127.0.0.1:11434/v1/embeddings',
    );
    await user.type(within(dialog).getByPlaceholderText('text-embedding-3-small'), 'nomic-embed');
    await user.type(within(dialog).getByPlaceholderText('sk-...'), 'sk-secret');
    await user.click(within(dialog).getByRole('switch', { name: 'Allow local loopback' }));

    // 403 keeps sheet open
    await user.click(within(dialog).getByRole('button', { name: 'Save Policy' }));
    expect(
      await screen.findByText('Access denied for bucket or target table.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    // 500 keeps sheet open
    await user.click(within(dialog).getByRole('button', { name: 'Save Policy' }));
    expect(await screen.findByText('Auto-RAG policy save failed (500)')).toBeInTheDocument();

    // Retry succeeds and closes sheet
    await user.click(within(dialog).getByRole('button', { name: 'Save Policy' }));
    await waitFor(() =>
      expect(api.upsertAdminAutoRag).toHaveBeenLastCalledWith(
        expect.objectContaining({
          source_bucket: 'ml-data',
          dense_embed: expect.objectContaining({
            endpoint_url: 'http://127.0.0.1:11434/v1/embeddings',
            model: 'nomic-embed',
            api_key: 'sk-secret',
            allow_local_loopback: true,
          }),
        }),
        'csrf-admin',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('paginates >5 policies, resets to page 1 on filter change, and handles delete/replay API errors', async () => {
    const user = userEvent.setup();
    const items = [
      makeAutoRagItem('pol-1', 'b1', false, 1),
      makeAutoRagItem('pol-2', 'b1', false, 0),
      makeAutoRagItem('pol-3', 'b1', false, 0),
      makeAutoRagItem('pol-4', 'b1', false, 0),
      makeAutoRagItem('pol-5', 'b1', false, 0),
      makeAutoRagItem('pol-6', 'b1', true, 0),
    ];
    vi.mocked(api.listUserAutoRag).mockResolvedValue(items);
    vi.mocked(api.replayUserAutoRagDlq).mockRejectedValueOnce(new api.ApiError(502));
    vi.mocked(api.deleteUserAutoRag).mockRejectedValueOnce(new api.ApiError(403));

    wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" />);

    expect(await screen.findByText('pol-1')).toBeInTheDocument();
    expect(screen.queryByText('pol-6')).not.toBeInTheDocument();

    // Replay DLQ error toast
    await user.click(screen.getByRole('button', { name: 'Replay DLQ pol-1' }));
    expect(await screen.findByText('DLQ replay failed (502)')).toBeInTheDocument();

    // Delete 403 error toast
    await user.click(screen.getByRole('button', { name: 'Delete pol-1' }));
    expect(
      await screen.findByText('Access denied for Auto-RAG policy delete.'),
    ).toBeInTheDocument();

    // Move to page 2 -> see pol-6
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('pol-6')).toBeInTheDocument();

    // Switching mode filter resets page to 1 and shows matching policy
    await user.click(screen.getByRole('combobox', { name: 'Auto-RAG mode filter' }));
    await user.click(await screen.findByRole('option', { name: 'Hybrid (BM25 + Vector)' }));
    await waitFor(() => {
      expect(screen.getByText('pol-6')).toBeInTheDocument();
      expect(screen.queryByText('pol-1')).not.toBeInTheDocument();
    });
  });

  it.each(['admin', 'user'] as const)(
    'distinguishes %s list failure, stale rows and valid empty results',
    async (scope) => {
      const user = userEvent.setup();
      const list = vi.mocked(scope === 'admin' ? api.listAdminAutoRag : api.listUserAutoRag);
      const remove = vi.mocked(scope === 'admin' ? api.deleteAdminAutoRag : api.deleteUserAutoRag);
      const item = makeAutoRagItem('policy-stale', 'b1', false);
      const empty = t('autorag.empty', undefined, 'en');
      let rejectLoad!: (error: Error) => void;
      let resolveRetry!: (rows: AutoRagStatusReply[]) => void;
      list
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((_, reject) => {
              rejectLoad = reject;
            }),
        )
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveRetry = resolve;
            }),
        )
        .mockRejectedValueOnce(new TypeError('network offline'))
        .mockResolvedValueOnce([]);
      remove.mockResolvedValue({ deleted: true, policy_id: item.policy.policy_id });

      wrap(<AutoRagPanel scope={scope} csrfToken="csrf-token" />);
      expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
      expect(screen.queryByText(empty)).not.toBeInTheDocument();
      await act(async () => rejectLoad(new api.ApiError(503)));
      expect(screen.getByRole('alert')).toHaveTextContent('Could not load Auto-RAG Pipelines');
      expect(screen.queryByText(empty)).not.toBeInTheDocument();

      await user.click(screen.getByRole('button', { name: 'Try again' }));
      expect(screen.getByRole('button', { name: 'Try again' })).toBeDisabled();
      await act(async () => resolveRetry([item]));
      expect(screen.getByText('policy-stale')).toBeInTheDocument();
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();

      await user.click(screen.getByRole('button', { name: 'Delete policy-stale' }));
      expect(
        await screen.findByText(/Auto-RAG Pipelines could not be refreshed/),
      ).toBeInTheDocument();
      expect(screen.getByText('policy-stale')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Delete policy-stale' })).toBeDisabled();
      expect(screen.queryByText(empty)).not.toBeInTheDocument();
      expect(remove).toHaveBeenCalledTimes(1);

      await user.click(screen.getByRole('button', { name: 'Try again' }));
      expect(await screen.findByText(empty)).toBeInTheDocument();
      expect(screen.queryByText('policy-stale')).not.toBeInTheDocument();
      expect(screen.queryByText(/could not be refreshed/)).not.toBeInTheDocument();
      expect(list).toHaveBeenCalledTimes(4);
    },
  );

  it.each([
    { scope: 'user', bucket: 'b1' },
    { scope: 'admin', bucket: 'b2' },
  ] as const)(
    'discards old-scope rows and late refresh on transition to $scope/$bucket',
    async ({ scope, bucket }) => {
      let resolveOld!: (rows: AutoRagStatusReply[]) => void;
      let rejectNew!: (error: Error) => void;
      const old = makeAutoRagItem('old-policy', 'b1', false);
      vi.mocked(api.listAdminAutoRag)
        .mockReset()
        .mockResolvedValueOnce([old])
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveOld = resolve;
            }),
        );
      const next = vi.mocked(scope === 'admin' ? api.listAdminAutoRag : api.listUserAutoRag);
      next.mockImplementationOnce(
        () =>
          new Promise((_, reject) => {
            rejectNew = reject;
          }),
      );

      const { rerender } = wrap(<AutoRagPanel scope="admin" csrfToken="csrf" defaultBucket="b1" />);
      await screen.findByText('old-policy');
      rerender(
        <AutoRagPanel scope="admin" csrfToken="csrf" defaultBucket="b1" refreshSignal={1} />,
      );
      expect(screen.getByText('old-policy')).toBeInTheDocument();
      rerender(
        <AutoRagPanel scope={scope} csrfToken="csrf" defaultBucket={bucket} refreshSignal={1} />,
      );
      expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
      expect(screen.queryByText('old-policy')).not.toBeInTheDocument();
      await act(async () => resolveOld([old]));
      expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
      await act(async () => rejectNew(new api.ApiError(403)));
      expect(screen.getByRole('alert')).toHaveTextContent('Could not load Auto-RAG Pipelines');
      expect(screen.queryByText('old-policy')).not.toBeInTheDocument();
    },
  );
  it('refreshes the returned bucket after a deferred policy delete', async () => {
    const user = userEvent.setup();
    const item = makeAutoRagItem('old-policy', 'b1', false);
    const other = makeAutoRagItem('other-policy', 'b2', false);
    const list = vi
      .mocked(api.listUserAutoRag)
      .mockReset()
      .mockResolvedValueOnce([item])
      .mockResolvedValueOnce([other])
      .mockResolvedValueOnce([item])
      .mockResolvedValueOnce([]);
    let resolveDelete!: (result: Awaited<ReturnType<typeof api.deleteUserAutoRag>>) => void;
    vi.mocked(api.deleteUserAutoRag)
      .mockReset()
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveDelete = resolve;
          }),
      );
    const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b1" />);
    await user.click(await screen.findByRole('button', { name: 'Delete old-policy' }));
    rerender(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b2" />);
    await screen.findByText('other-policy');
    rerender(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b1" />);
    await screen.findByText('old-policy');
    expect(screen.getByRole('button', { name: 'Delete old-policy' })).toBeDisabled();
    await act(async () => resolveDelete({ deleted: true, policy_id: 'old-policy' }));
    expect(list.mock.calls).toEqual(['b1', 'b2', 'b1', 'b1'].map(bucketLoadCall));
    expect(screen.getByText(t('autorag.empty', undefined, 'en'))).toBeInTheDocument();
    expect(screen.queryByText('old-policy')).not.toBeInTheDocument();
  });

  it.each(['b1', 'b3'])(
    'refreshes %s after an upsert submitted before the previous bucket is known',
    async (activeBucket) => {
      const user = userEvent.setup();
      const oldPolicy = makeAutoRagItem('rag-b1', activeBucket, false);
      let resolveInitialList!: (rows: AutoRagStatusReply[]) => void;
      const list = vi
        .mocked(api.listUserAutoRag)
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveInitialList = resolve;
            }),
        );
      if (activeBucket !== 'b1') list.mockResolvedValueOnce([oldPolicy]);
      list.mockResolvedValueOnce([]);
      let resolveSave!: (result: AutoRagStatusReply) => void;
      const save = vi
        .mocked(api.upsertUserAutoRag)
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveSave = resolve;
            }),
        );

      const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b1" />);
      await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
      const dialog = await screen.findByRole('dialog');
      const bucket = within(dialog).getByPlaceholderText('knowledge-base');
      await user.clear(bucket);
      await user.type(bucket, 'b2');
      await user.click(within(dialog).getByRole('button', { name: 'Save Policy' }));
      expect(save).toHaveBeenCalledWith(
        expect.objectContaining({ policy_id: 'rag-b1', source_bucket: 'b2' }),
        'csrf',
      );

      // The pre-save list arrives while the upsert is still in flight. In the
      // transition case the mounted bucket may be neither submission nor destination.
      if (activeBucket !== 'b1') {
        rerender(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket={activeBucket} />);
      }
      await act(async () => resolveInitialList(activeBucket === 'b1' ? [oldPolicy] : []));
      expect(await screen.findByText('rag-b1')).toBeInTheDocument();
      expect(list.mock.calls).toEqual(
        (activeBucket === 'b1' ? ['b1'] : ['b1', activeBucket]).map(bucketLoadCall),
      );

      await act(async () => resolveSave(makeAutoRagItem('rag-b1', 'b2', false)));
      expect(list.mock.calls).toEqual(
        (activeBucket === 'b1' ? ['b1', 'b1'] : ['b1', activeBucket, activeBucket]).map(bucketLoadCall),
      );
      expect(screen.getByText(t('autorag.empty', undefined, 'en'))).toBeInTheDocument();
      expect(screen.queryByText('rag-b1')).not.toBeInTheDocument();
    },
  );

  it.each([false, true])(
    'does not close a new bucket policy sheet after a retired save completes (known previous: %s)',
    async (knownPrevious) => {
      const user = userEvent.setup();
      const list = vi
        .mocked(api.listUserAutoRag)
        .mockReset()
        .mockResolvedValueOnce(knownPrevious ? [makeAutoRagItem('rag-b1', 'b1', false)] : [])
        .mockResolvedValue([]);
      let resolveSave!: (result: AutoRagStatusReply) => void;
      vi.mocked(api.upsertUserAutoRag)
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveSave = resolve;
            }),
        );
      const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b1" />);
      if (knownPrevious) await screen.findByText('rag-b1');
      else await screen.findByText(t('autorag.empty', undefined, 'en'));
      await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
      await user.click(
        within(await screen.findByRole('dialog')).getByRole('button', { name: 'Save Policy' }),
      );
      expect(api.upsertUserAutoRag).toHaveBeenCalledTimes(1);

      rerender(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b2" />);
      await user.keyboard('{Escape}');
      await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
      const newSheet = await screen.findByRole('dialog');
      expect(within(newSheet).getByPlaceholderText('knowledge-base')).toHaveValue('b2');
      await act(async () => resolveSave(makeAutoRagItem('rag-b1', 'b1', false)));
      expect(newSheet).toBeInTheDocument();
      expect(within(newSheet).getByPlaceholderText('knowledge-base')).toHaveValue('b2');
      expect(list.mock.calls).toEqual(
        (knownPrevious ? ['b1', 'b2'] : ['b1', 'b2', 'b2']).map(bucketLoadCall),
      );
    },
  );
});

describe('ShieldSection & shieldTypes helpers', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('parseExemptList deduplicates comma/newline entries, normalizeShieldPolicy fills arrays, and buildShieldLocalAcknowledgement builds local-only acknowledgements', () => {
    expect(parseExemptList(' svc:a, svc:b\nsvc:a ,  , svc:c\n')).toEqual([
      'svc:a',
      'svc:b',
      'svc:c',
    ]);

    const normalized = normalizeShieldPolicy({
      ...DEFAULT_SHIELD_POLICY,
      exempt_principals: undefined as unknown as string[],
      exempt_buckets: undefined as unknown as string[],
    });
    expect(normalized.exempt_principals).toEqual([]);
    expect(normalized.exempt_buckets).toEqual([]);

    expect(buildShieldLocalAcknowledgement(null)).toBeNull();

    const lock: WormLockRecord = {
      lock_id: 'lock-99',
      scope: 'bucket:ledger',
      snapshot_id: 'snap-99',
      branch_id: null,
      base_generation: 99,
      retain_until_ms: 1_800_000_000_000,
      sealed_at_ms: 1_700_000_000_000,
      reason: 'spike',
      principal_id: 'user:eve',
      sealed_by: 'engine',
    };
    const restoreAck = buildShieldLocalAcknowledgement({ kind: 'restore_worm', lock });
    expect(restoreAck?.action).toBe('RestoreWormSnapshot');
    expect(restoreAck?.target).toBe('lock-99');
    expect(restoreAck?.expectedText).toBe('lock-99');
    expect(restoreAck?.localTimeoutMs).toBe(SHIELD_LOCAL_ACK_TIMEOUT_MS);
    expect(restoreAck).not.toHaveProperty('confirmation_digest');
    expect(restoreAck).not.toHaveProperty('confirmation_token');
    expect(restoreAck).not.toHaveProperty('expires_at');
    expect(restoreAck).not.toHaveProperty('ttl_seconds');

    const principal: QuarantinedPrincipal = {
      principal_id: 'user:eve',
      reason: 'burst',
      incident_id: 'inc-9',
      worm_lock_id: 'lock-99',
      quarantined_at_ms: 1_700_000_000_000,
      quarantined_by: 'engine',
    };
    const releaseAck = buildShieldLocalAcknowledgement({ kind: 'release_quarantine', principal });
    expect(releaseAck?.action).toBe('UnquarantinePrincipal');
    expect(releaseAck?.target).toBe('user:eve');
    expect(releaseAck?.expectedText).toBe('user:eve');
    expect(releaseAck?.localTimeoutMs).toBe(SHIELD_LOCAL_ACK_TIMEOUT_MS);
    expect(releaseAck).not.toHaveProperty('confirmation_digest');
    expect(releaseAck).not.toHaveProperty('confirmation_token');
    expect(releaseAck).not.toHaveProperty('expires_at');
    expect(releaseAck).not.toHaveProperty('ttl_seconds');
  });

  it('edits Shield numeric thresholds, toggles switches, and reports save error toast on failure', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getShieldStatus).mockRejectedValueOnce(new api.ApiError(503));
    vi.mocked(api.updateShieldPolicy)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockImplementationOnce(async (p) => p);

    wrap(<ShieldSection csrfToken="csrf-admin" />);

    // Falls back to defaults when getShieldStatus fails
    const minOpsInput = await screen.findByLabelText('Min Burst Ops');
    expect(minOpsInput).toHaveValue(32);

    fireEvent.change(minOpsInput, { target: { value: '64' } });
    await user.click(screen.getByRole('switch', { name: 'Auto Quarantine Principal' }));

    await user.click(screen.getByRole('button', { name: 'Save Shield Policy' }));
    expect(await screen.findByText('Save failed (500)')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Save Shield Policy' }));
    await waitFor(() =>
      expect(api.updateShieldPolicy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          min_burst_ops: 64,
          auto_quarantine_principal: false,
        }),
        'csrf-admin',
      ),
    );
    expect(await screen.findByText('Saved Ransomware Shield policy')).toBeInTheDocument();
  });

  it('cancelling GuardedAdminDialog closes dialog without invoking restoreShieldWorm', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getShieldStatus).mockResolvedValueOnce({
      policy: DEFAULT_SHIELD_POLICY,
      active_worm_locks: [
        {
          lock_id: 'lock-cancel',
          scope: 'bucket:ops',
          snapshot_id: 'snap-1',
          branch_id: null,
          base_generation: 5,
          retain_until_ms: 1_800_000_000_000,
          sealed_at_ms: 1_700_000_000_000,
          reason: 'test',
          principal_id: 'user:ops',
          sealed_by: 'admin',
        },
      ],
      quarantined_principals: [],
      suspected_alerts_total: 1,
    });

    wrap(<ShieldSection csrfToken="csrf-admin" />);

    await user.click(await screen.findByRole('button', { name: 'Restore' }));
    const alertDlg = await screen.findByRole('alertdialog');
    await user.click(within(alertDlg).getByRole('button', { name: 'Cancel' }));

    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(api.restoreShieldWorm).not.toHaveBeenCalled();
  });
});
