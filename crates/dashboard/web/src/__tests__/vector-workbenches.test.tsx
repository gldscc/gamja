import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { VectorWorkbench } from '@/components/admin/VectorWorkbench';
import { NotificationProvider } from '@/components/shared/notifications';
import {
  buildPayloadFilter,
  clampTopK,
  formatAttrSummary,
  formatItemPreview,
  parseMultiVectorInput,
  parseVectorInput,
} from '@/components/shared/vectorQuery';
import { TooltipProvider } from '@/components/ui/tooltip';
import { VectorHybridWorkbench } from '@/components/user/tables/VectorHybridWorkbench';
import * as api from '@/lib/api';
import type { HybridScoredItem, HybridSearchResponse, TableOverviewView } from '@/lib/types';
import { SAMPLE_TABLE } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    hybridSearchTable: vi.fn(),
    multiVecSearchTable: vi.fn(),
    userHybridSearchTable: vi.fn(),
    userMultiVecSearchTable: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

function makeHits(count: number): HybridScoredItem[] {
  return Array.from({ length: count }, (_, i) => ({
    key: { pk: { String: `doc#${i + 1}` } },
    score: 0.99 - i * 0.05,
    dense_rank: i + 1,
    sparse_rank: i + 2,
    item: { title: { S: `Result ${i + 1}` }, embedding: { V: [0.1, 0.2] } },
  }));
}

function deferredSearch() {
  let resolve!: (response: HybridSearchResponse) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<HybridSearchResponse>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('components/shared/vectorQuery helpers', () => {
  it('clamps topK, parses dense/multi vectors, and rejects empty or malformed multi-vector input', () => {
    expect(clampTopK('0')).toBe(10);
    expect(clampTopK('-5')).toBe(1);
    expect(clampTopK('abc')).toBe(10);
    expect(clampTopK('42')).toBe(42);
    expect(clampTopK('9999')).toBe(1024);

    expect(parseVectorInput('0.1, 0.2, bad, 0.3')).toEqual([0.1, 0.2, 0.3]);
    expect(parseVectorInput('nan, invalid')).toEqual([]);

    expect(parseMultiVectorInput('[[0.1, 0.2], [0.3, 0.4]]', 'err')).toEqual([
      [0.1, 0.2],
      [0.3, 0.4],
    ]);
    expect(() => parseMultiVectorInput('[]', 'Must be non-empty')).toThrow('Must be non-empty');
    expect(() => parseMultiVectorInput('{bad', 'Must be non-empty')).toThrow();
  });

  it('builds all payload filter operators and formats attribute summaries / item previews', () => {
    expect(buildPayloadFilter('', 'eq', 'acme', '')).toBeNull();
    expect(buildPayloadFilter('tenant', 'none', 'acme', '')).toBeNull();
    expect(buildPayloadFilter('tenant', 'eq', 'acme', '')).toEqual({
      Eq: { attribute: 'tenant', value: 'acme' },
    });
    expect(buildPayloadFilter('tier', 'eq', '42', '')).toEqual({
      Eq: { attribute: 'tier', value: 42 },
    });
    expect(buildPayloadFilter('active', 'booleq', 'TRUE', '')).toEqual({
      BoolEq: { attribute: 'active', value: true },
    });
    expect(buildPayloadFilter('active', 'booleq', 'false', '')).toEqual({
      BoolEq: { attribute: 'active', value: false },
    });
    expect(buildPayloadFilter('price', 'range', '10', '500')).toEqual({
      Range: { attribute: 'price', min: 10, max: 500 },
    });
    expect(buildPayloadFilter('price', 'range', '', 'bad')).toEqual({
      Range: { attribute: 'price', min: null, max: null },
    });
    expect(buildPayloadFilter('tags', 'tag', 'ml, rag, , nvme', '')).toEqual({
      TagContainsAny: { attribute: 'tags', tags: ['ml', 'rag', 'nvme'] },
    });

    expect(formatAttrSummary(null)).toBe('-');
    expect(formatAttrSummary({ S: 'hello' })).toBe('hello');
    expect(formatAttrSummary({ N: '7' })).toBe('7');
    expect(formatAttrSummary({ Bool: true })).toBe('true');
    expect(formatAttrSummary({ Ss: ['a', 'b', 'c', 'd', 'e'] })).toBe('[a, b, c, d]');
    expect(formatAttrSummary({ V: [1, 2, 3] })).toBe('[vec(3)]');
    expect(formatAttrSummary({ SV: [1, 2] })).toBe('[sparse(2)]');
    expect(formatAttrSummary({ MV: [[1]] })).toBe('[mv(1)]');

    expect(formatItemPreview(null)).toBe('-');
    expect(
      formatItemPreview({
        embedding: { V: [0.1] },
        tokens: { MV: [[0.2]] },
        title: { S: 'Doc' },
        score: { N: '10' },
      }),
    ).toBe('title=Doc · score=10');
  });
});

describe('Admin VectorWorkbench interactive modes, validation, pagination, and errors', () => {
  const tableWithPayloads: TableOverviewView = {
    ...SAMPLE_TABLE,
    payload_indexes: [
      ...SAMPLE_TABLE.payload_indexes,
      { name: 'category_idx', attribute: 'category', field_type: 'Keyword' },
    ],
  };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('runs Dense RaBitQ4 search, renders QueryPlanBanner, paginates >5 hits, and toggles Explain', async () => {
    const user = userEvent.setup();
    vi.mocked(api.hybridSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: makeHits(6),
      plan: {
        execution_path: 'IvfRaBitQ4',
        estimated_candidates: 128,
        selectivity_bps: 8500,
      },
    });

    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    // Toggle Explain off before running
    await user.click(screen.getByRole('switch', { name: 'Explain plan' }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));

    await waitFor(() =>
      expect(api.hybridSearchTable).toHaveBeenCalledWith(
        'docs_rag',
        expect.objectContaining({
          dense_index: 'vec_idx',
          dense_vector: [0.1, 0.2, 0.3, 0.4],
          sparse_index: null,
          text_query: null,
          fusion: null,
          explain: false,
          top_k: 10,
        }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );

    expect(await screen.findByText('IvfRaBitQ4')).toBeInTheDocument();
    expect(screen.getByText('doc#1')).toBeInTheDocument();
    expect(screen.queryByText('doc#6')).not.toBeInTheDocument();

    // Paginate to page 2
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('doc#6')).toBeInTheDocument();
  });

  it('switches to BM25 RRF and Payload PreFilterExact modes and builds matching query payloads', async () => {
    const user = userEvent.setup();
    vi.mocked(api.hybridSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: [],
      plan: null,
    });

    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    // Switch to BM25 RRF
    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'BM25 RRF' }));

    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    await waitFor(() =>
      expect(api.hybridSearchTable).toHaveBeenCalledWith(
        'docs_rag',
        expect.objectContaining({
          sparse_index: 'bm25_idx',
          text_query: 'nvme latency',
          fusion: { Rrf: { k: 60 } },
        }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );

    // Switch to Payload PreFilterExact (auto-selects Eq operator)
    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'Payload PreFilterExact' }));

    const filterInput = screen.getByPlaceholderText('acme / 100 / true');
    await waitFor(() => expect(filterInput).toBeEnabled());
    await user.type(filterInput, 'acme');
    await user.click(screen.getByRole('button', { name: 'Run Search' }));

    await waitFor(() =>
      expect(api.hybridSearchTable).toHaveBeenLastCalledWith(
        'docs_rag',
        expect.objectContaining({
          payload_filter: { Eq: { attribute: 'tenant', value: 'acme' } },
        }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
  });

  it.each(['Dense RaBitQ4', 'BM25 RRF', 'Payload PreFilterExact', 'ColBERT MaxSim'])(
    'exposes and submits each selected payload attribute in %s',
    async (mode) => {
      const user = userEvent.setup();
      const response = {
        table: tableWithPayloads.name,
        table_id: tableWithPayloads.table_id,
        items: [],
        plan: null,
      };
      vi.mocked(api.hybridSearchTable).mockResolvedValue(response);
      vi.mocked(api.multiVecSearchTable).mockResolvedValue(response);
      const search = mode === 'ColBERT MaxSim' ? api.multiVecSearchTable : api.hybridSearchTable;
      wrap(<VectorWorkbench tables={[tableWithPayloads]} csrfToken="csrf-admin" />);

      if (mode !== 'Dense RaBitQ4') {
        await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
        await user.click(await screen.findByRole('option', { name: mode }));
      }

      const attribute = screen.getByRole('combobox', { name: 'Payload attribute' });
      const operator = screen.getByRole('combobox', { name: 'Payload filter operator' });
      const value = screen.getByPlaceholderText('acme / 100 / true');
      const run = screen.getByRole('button', { name: 'Run Search' });
      expect(attribute).toBeVisible();
      expect(attribute).toBeEnabled();
      expect(attribute).toHaveTextContent('tenant (Keyword)');
      expect(operator).toBeVisible();
      expect(value).toBeVisible();
      if (mode !== 'Payload PreFilterExact') {
        await user.click(operator);
        await user.click(await screen.findByRole('option', { name: 'Eq' }));
      }
      expect(operator).toHaveTextContent('Eq');
      fireEvent.change(value, { target: { value: 'acme' } });

      await user.click(run);
      expect(search).toHaveBeenLastCalledWith(
        tableWithPayloads.name,
        expect.objectContaining({ payload_filter: { Eq: { attribute: 'tenant', value: 'acme' } } }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      );

      await user.click(attribute);
      await user.click(await screen.findByRole('option', { name: 'category (Keyword)' }));
      expect(attribute).toHaveTextContent('category (Keyword)');
      expect(operator).toHaveTextContent('Eq');
      expect(value).toHaveValue('acme');
      await user.click(run);
      expect(search).toHaveBeenLastCalledWith(
        tableWithPayloads.name,
        expect.objectContaining({ payload_filter: { Eq: { attribute: 'category', value: 'acme' } } }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      );

      await user.click(operator);
      await user.click(await screen.findByRole('option', { name: 'No filter' }));
      expect(operator).toHaveTextContent('No filter');
      expect(value).toBeDisabled();
      await user.click(run);
      expect(search).toHaveBeenLastCalledWith(
        tableWithPayloads.name,
        expect.objectContaining({ payload_filter: null }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      );
      expect(search).toHaveBeenCalledTimes(3);
    },
  );

  it('retains the visible filter across mode transitions and defaults an inactive filter on entering PreFilterExact', async () => {
    const user = userEvent.setup();
    wrap(<VectorWorkbench tables={[tableWithPayloads]} csrfToken="csrf-admin" />);

    const switchMode = async (mode: string) => {
      await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
      await user.click(await screen.findByRole('option', { name: mode }));
    };

    await user.click(screen.getByRole('combobox', { name: 'Payload attribute' }));
    await user.click(await screen.findByRole('option', { name: 'category (Keyword)' }));
    await user.click(screen.getByRole('combobox', { name: 'Payload filter operator' }));
    await user.click(await screen.findByRole('option', { name: 'Eq' }));
    fireEvent.change(screen.getByPlaceholderText('acme / 100 / true'), {
      target: { value: 'docs' },
    });

    for (const mode of ['BM25 RRF', 'ColBERT MaxSim', 'Payload PreFilterExact', 'Dense RaBitQ4']) {
      await switchMode(mode);
      expect(screen.getByRole('combobox', { name: 'Payload attribute' })).toHaveTextContent(
        'category (Keyword)',
      );
      expect(screen.getByRole('combobox', { name: 'Payload filter operator' })).toHaveTextContent('Eq');
      expect(screen.getByPlaceholderText('acme / 100 / true')).toHaveValue('docs');
    }

    await user.click(screen.getByRole('combobox', { name: 'Payload filter operator' }));
    await user.click(await screen.findByRole('option', { name: 'No filter' }));
    for (const mode of ['BM25 RRF', 'ColBERT MaxSim']) {
      await switchMode(mode);
      expect(screen.getByRole('combobox', { name: 'Payload filter operator' })).toHaveTextContent(
        'No filter',
      );
    }

    await switchMode('Payload PreFilterExact');
    expect(screen.getByRole('combobox', { name: 'Payload attribute' })).toHaveTextContent(
      'category (Keyword)',
    );
    expect(screen.getByRole('combobox', { name: 'Payload filter operator' })).toHaveTextContent('Eq');
    expect(screen.getByPlaceholderText('acme / 100 / true')).toHaveValue('docs');
  });

  it('does not submit the previous attribute when switching to a table with no payload indexes', async () => {
    const user = userEvent.setup();
    const table: TableOverviewView = {
      ...SAMPLE_TABLE,
      name: 'without_payloads',
      table_id: SAMPLE_TABLE.table_id + 1,
      payload_indexes: [],
    };
    vi.mocked(api.multiVecSearchTable).mockResolvedValue({
      table: table.name,
      table_id: table.table_id,
      items: [],
      plan: null,
    });
    wrap(<VectorWorkbench tables={[tableWithPayloads, table]} csrfToken="csrf-admin" />);

    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'Payload PreFilterExact' }));
    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'ColBERT MaxSim' }));

    await user.click(screen.getByRole('combobox', { name: 'Payload attribute' }));
    await user.click(await screen.findByRole('option', { name: 'category (Keyword)' }));
    fireEvent.change(screen.getByPlaceholderText('acme / 100 / true'), {
      target: { value: 'docs' },
    });
    await user.click(screen.getByRole('combobox', { name: 'Target table' }));
    await user.click(await screen.findByRole('option', { name: table.name }));

    expect(screen.getByRole('combobox', { name: 'Payload attribute' })).toBeDisabled();
    expect(screen.getByRole('combobox', { name: 'Payload attribute' })).toHaveTextContent('None');
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(api.multiVecSearchTable).toHaveBeenCalledWith(
      table.name,
      expect.objectContaining({ payload_filter: null }),
      'csrf-admin',
      { signal: expect.any(AbortSignal) },
    );
  });

  it('validates ColBERT MaxSim JSON input inline and runs multiVecSearchTable on valid input', async () => {
    const user = userEvent.setup();
    vi.mocked(api.multiVecSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: makeHits(1),
      plan: { execution_path: 'ColBertMaxSim', estimated_candidates: 16, selectivity_bps: 10000 },
    });

    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'ColBERT MaxSim' }));

    const mvInput = screen.getByPlaceholderText('[[0.1, 0.2], [0.3, 0.4]]');
    fireEvent.change(mvInput, { target: { value: '[]' } });
    await user.click(screen.getByRole('button', { name: 'Run Search' }));

    expect(
      await screen.findByText('Multi-vector query must be a non-empty JSON array of vectors'),
    ).toBeInTheDocument();
    expect(api.multiVecSearchTable).not.toHaveBeenCalled();

    fireEvent.change(mvInput, { target: { value: '[[0.5, 0.5]]' } });
    await user.click(screen.getByRole('button', { name: 'Run Search' }));

    await waitFor(() =>
      expect(api.multiVecSearchTable).toHaveBeenCalledWith(
        'docs_rag',
        expect.objectContaining({
          index_name: 'colbert_idx',
          query_vectors: [[0.5, 0.5]],
        }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(await screen.findByText('ColBertMaxSim')).toBeInTheDocument();
  });

  it.each(['table', 'mode'] as const)(
    'cancels a submitted ordinary query when the %s changes and ignores its late result',
    async (selection) => {
      const user = userEvent.setup();
      const first = deferredSearch();
      const second = deferredSearch();
      const otherTable: TableOverviewView = { ...SAMPLE_TABLE, table_id: 2, name: 'other_rag' };
      const hybridSearch = vi.mocked(api.hybridSearchTable);
      const multiVecSearch = vi.mocked(api.multiVecSearchTable);
      hybridSearch.mockReturnValueOnce(first.promise);
      if (selection === 'table') {
        hybridSearch.mockReturnValueOnce(second.promise);
      } else {
        multiVecSearch.mockReturnValueOnce(second.promise);
      }

      wrap(<VectorWorkbench tables={[SAMPLE_TABLE, otherTable]} csrfToken="csrf-admin" />);

      await user.click(screen.getByRole('button', { name: 'Run Search' }));
      const firstSignal = hybridSearch.mock.calls[0][3]?.signal;
      expect(firstSignal?.aborted).toBe(false);

      const tableChanged = selection === 'table';
      const newTable = tableChanged ? otherTable : SAMPLE_TABLE;
      await user.click(screen.getByRole('combobox', {
        name: tableChanged ? 'Target table' : 'Vector query mode',
      }));
      await user.click(await screen.findByRole('option', {
        name: tableChanged ? otherTable.name : 'ColBERT MaxSim',
      }));

      expect(firstSignal?.aborted).toBe(true);
      const run = screen.getByRole('button', { name: 'Run Search' });
      expect(run).toBeEnabled();
      await user.click(run);
      const newCall = tableChanged ? hybridSearch.mock.calls[1] : multiVecSearch.mock.calls[0];
      expect(newCall[0]).toBe(newTable.name);
      expect(newCall[3]?.signal?.aborted).toBe(false);

      await act(async () => {
        first.resolve({
          table: SAMPLE_TABLE.name,
          table_id: SAMPLE_TABLE.table_id,
          items: makeHits(1),
          plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
        });
      });
      expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
      expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
      expect(run).toBeDisabled();

      await act(async () => {
        second.resolve({
          table: newTable.name,
          table_id: newTable.table_id,
          items: makeHits(2).slice(1),
          plan: null,
        });
      });
      expect(screen.getByText('doc#2')).toBeInTheDocument();
      expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
      expect(run).toBeEnabled();
    },
  );

  it('invalidates a pending multi-vector query on an invalid edit even without a replacement request', async () => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    const multiVecSearch = vi.mocked(api.multiVecSearchTable);
    multiVecSearch.mockReturnValueOnce(pending.promise);
    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'ColBERT MaxSim' }));
    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    const signal = multiVecSearch.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);

    fireEvent.change(screen.getByPlaceholderText('[[0.1, 0.2], [0.3, 0.4]]'), {
      target: { value: '[]' },
    });
    expect(signal?.aborted).toBe(true);
    await act(async () => {
      pending.resolve({
        table: SAMPLE_TABLE.name,
        table_id: SAMPLE_TABLE.table_id,
        items: makeHits(1),
        plan: { execution_path: 'ColBertMaxSim', estimated_candidates: 16, selectivity_bps: 10000 },
      });
    });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('ColBertMaxSim')).not.toBeInTheDocument();
    expect(run).toBeEnabled();

    await user.click(run);
    expect(
      await screen.findByText('Multi-vector query must be a non-empty JSON array of vectors'),
    ).toBeInTheDocument();
    expect(multiVecSearch).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('ColBertMaxSim')).not.toBeInTheDocument();
  });

  it('hides successful hits and plans on edits, edit-and-revert, and a failed replacement', async () => {
    const user = userEvent.setup();
    const failed = deferredSearch();
    vi.mocked(api.hybridSearchTable)
      .mockResolvedValueOnce({
        table: SAMPLE_TABLE.name,
        table_id: SAMPLE_TABLE.table_id,
        items: makeHits(1),
        plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
      })
      .mockReturnValueOnce(failed.promise);
    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    expect(await screen.findByText('doc#1')).toBeInTheDocument();
    expect(screen.getByText('IvfRaBitQ4')).toBeInTheDocument();

    const input = screen.getByPlaceholderText('0.1, 0.2, 0.3, 0.4');
    fireEvent.change(input, { target: { value: '0.5, 0.6' } });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
    fireEvent.change(input, { target: { value: '0.1, 0.2, 0.3, 0.4' } });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    fireEvent.change(input, { target: { value: '0.5, 0.6' } });

    await user.click(run);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    await act(async () => failed.reject(new api.ApiError(500)));
    expect(screen.getByText('Query failed (500)')).toBeInTheDocument();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
    expect(screen.queryByText('No matching items returned.')).not.toBeInTheDocument();
  });

  it('clears results for a same-query resubmission, and ignores an aborted error after an edit', async () => {
    const user = userEvent.setup();
    const failed = deferredSearch();
    const stale = deferredSearch();
    vi.mocked(api.hybridSearchTable)
      .mockResolvedValueOnce({
        table: SAMPLE_TABLE.name,
        table_id: SAMPLE_TABLE.table_id,
        items: makeHits(1),
        plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
      })
      .mockReturnValueOnce(failed.promise)
      .mockReturnValueOnce(stale.promise);
    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    expect(await screen.findByText('doc#1')).toBeInTheDocument();

    await user.click(run);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
    await act(async () => failed.reject(new api.ApiError(500)));
    expect(screen.getByText('Query failed (500)')).toBeInTheDocument();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();

    await user.click(run);
    const signal = vi.mocked(api.hybridSearchTable).mock.calls[2][3]?.signal;
    await user.click(screen.getByRole('switch', { name: 'Explain plan' }));
    expect(signal?.aborted).toBe(true);
    await act(async () => stale.reject(new api.ApiError(429)));
    expect(screen.queryByText('Query failed (429)')).not.toBeInTheDocument();
    expect(screen.queryByText('Query failed (500)')).not.toBeInTheDocument();
    expect(run).toBeEnabled();
  });

  it('preserves results across table metadata refreshes but invalidates a replaced table identity', async () => {
    const user = userEvent.setup();
    vi.mocked(api.hybridSearchTable).mockResolvedValueOnce({
      table: SAMPLE_TABLE.name,
      table_id: SAMPLE_TABLE.table_id,
      items: makeHits(1),
      plan: null,
    });
    const { rerender } = render(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('doc#1')).toBeInTheDocument();

    rerender(<VectorWorkbench tables={[{ ...SAMPLE_TABLE }]} csrfToken="csrf-admin" />);
    expect(screen.getByText('doc#1')).toBeInTheDocument();

    const replacement = { ...SAMPLE_TABLE, table_id: SAMPLE_TABLE.table_id + 1 };
    rerender(<VectorWorkbench tables={[replacement]} csrfToken="csrf-admin" />);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
  });

  it('displays API error banner on 500 failure and disables Run Search when tables list is empty', async () => {
    const user = userEvent.setup();
    vi.mocked(api.hybridSearchTable).mockRejectedValueOnce(new api.ApiError(500));

    const { rerender } = wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('Query failed (500)')).toBeInTheDocument();

    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <VectorWorkbench tables={[]} csrfToken="csrf-admin" />
        </NotificationProvider>
      </TooltipProvider>,
    );
    expect(screen.getByRole('button', { name: 'Run Search' })).toBeDisabled();
  });
});

describe('User VectorHybridWorkbench interactive modes, errors, table reset, and SDK snippets', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it('runs ColBERT MaxSim with branchRequestOptions, validates invalid JSON, and surfaces ApiError(429)', async () => {
    const user = userEvent.setup();
    const branchOpts = { branchName: 'exp-rag', asOfMs: 1_700_000_000_000 };
    vi.mocked(api.userMultiVecSearchTable)
      .mockRejectedValueOnce(new api.ApiError(429))
      .mockResolvedValueOnce({
        table: 'docs_rag',
        table_id: 1,
        items: makeHits(1),
        plan: { execution_path: 'ColBertMaxSim', estimated_candidates: 8, selectivity_bps: 10000 },
      });

    wrap(
      <VectorHybridWorkbench
        activeTable={SAMPLE_TABLE}
        tableEndpoint="https://table.gamja.local"
        csrfToken="csrf-user"
        branchRequestOptions={branchOpts}
      />,
    );

    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'ColBERT MaxSim' }));

    // Empty array triggers inline validation error
    const mvInput = screen.getByDisplayValue('[[0.1, 0.2], [0.3, 0.4]]');
    fireEvent.change(mvInput, { target: { value: '[]' } });
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(
      await screen.findByText('Multi-vector query must be a non-empty JSON array.'),
    ).toBeInTheDocument();
    expect(api.userMultiVecSearchTable).not.toHaveBeenCalled();

    // Valid input -> first call fails with 429
    fireEvent.change(mvInput, { target: { value: '[[0.2, 0.8]]' } });
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('Search failed (429)')).toBeInTheDocument();

    // Retry succeeds with branchRequestOptions forwarded
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    await waitFor(() =>
      expect(api.userMultiVecSearchTable).toHaveBeenLastCalledWith(
        'docs_rag',
        expect.objectContaining({
          index_name: 'colbert_idx',
          query_vectors: [[0.2, 0.8]],
        }),
        'csrf-user',
        branchOpts,
      ),
    );
    expect(await screen.findByText('ColBertMaxSim')).toBeInTheDocument();
  });

  it('resets prior results/errors when activeTable changes and copies boto3 + gamja_rag SDK snippets', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    vi.mocked(api.userHybridSearchTable).mockResolvedValueOnce({
      table: 'docs_rag',
      table_id: 1,
      items: makeHits(2),
      plan: null,
    });

    const { rerender } = wrap(
      <VectorHybridWorkbench
        activeTable={SAMPLE_TABLE}
        tableEndpoint="https://table.gamja.local"
        csrfToken="csrf-user"
      />,
    );

    // Copy both SDK snippets
    const copyBtns = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyBtns[0]);
    expect(writeTextSpy).toHaveBeenCalledWith(expect.stringContaining('boto3.client("dynamodb"'));
    await user.click(copyBtns[1]);
    expect(writeTextSpy).toHaveBeenCalledWith(expect.stringContaining('from gamja_rag import GamjaClient'));

    // Run search -> displays hits
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('doc#1')).toBeInTheDocument();

    // Switching activeTable resets prior results
    const otherTable: TableOverviewView = {
      ...SAMPLE_TABLE,
      table_id: 2,
      name: 'other_rag',
    };
    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <VectorHybridWorkbench
            activeTable={otherTable}
            tableEndpoint="https://table.gamja.local"
            csrfToken="csrf-user"
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(
      screen.getByText('Run a vector or hybrid query to inspect results.'),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('navigation', { name: 'User vector hits pagination' }),
    ).not.toBeInTheDocument();
  });
});
