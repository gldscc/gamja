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
  type PayloadOpKind,
} from '@/components/shared/vectorQuery';
import { TooltipProvider } from '@/components/ui/tooltip';
import { VectorHybridWorkbench } from '@/components/user/tables/VectorHybridWorkbench';
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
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

// A preview may read an array's length, never its elements or toJSON.
function lengthOnly<T>(values: T[]): T[] {
  return new Proxy(values, {
    get(target, key, receiver) {
      if (key !== 'length') throw new Error(`Unexpected collection access: ${String(key)}`);
      return Reflect.get(target, key, receiver);
    },
  });
}

function trackRecord(record: Record<string, unknown>) {
  const enumerated = new Set<PropertyKey>();
  const read = new Set<PropertyKey>();
  const value = new Proxy(record, {
    getOwnPropertyDescriptor(target, key) {
      enumerated.add(key);
      return Reflect.getOwnPropertyDescriptor(target, key);
    },
    get(target, key, receiver) {
      read.add(key);
      return Reflect.get(target, key, receiver);
    },
  });
  return { value, enumerated, read };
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

const PAYLOAD_INDEXES = [
  ...SAMPLE_TABLE.payload_indexes,
  { name: 'price_idx', attribute: 'price', field_type: 'Numeric' },
  { name: 'active_idx', attribute: 'active', field_type: 'Bool' },
  { name: 'tags_idx', attribute: 'tags', field_type: 'TagSet' },
];

describe('components/shared/vectorQuery helpers', () => {
  it('clamps topK', () => {
    expect(clampTopK('0')).toBe(10);
    expect(clampTopK('-5')).toBe(1);
    expect(clampTopK('abc')).toBe(10);
    expect(clampTopK('42')).toBe(42);
    expect(clampTopK('9999')).toBe(1024);
  });

  it('requires a dense vector unless optional and preserves all numeric positions', () => {
    expect(parseVectorInput('  ', 4, true)).toBeNull();
    expect(parseVectorInput('', undefined, true)).toBeNull();
    expect(() => parseVectorInput('  ', 4, false)).toThrow('Dense vector is required');
    expect(parseVectorInput('0, -2.5, +.3, 4e-2', 4, false)).toEqual([0, -2.5, 0.3, 0.04]);
    expect(() => parseVectorInput('1', undefined, false)).toThrow('Select a dense vector index');
  });

  it.each([
    '0.1, 0.2, bad, 0.3',
    'nan, invalid',
    '1,,2,3',
    ',1,2,3',
    '1,2,3,',
    '1,2, ,3',
    '1,2,3,Infinity',
    '1,2,3,1e309',
    '1,2,3,1e39',
    '1,2,3,0x10',
    '1,2,3',
    '1,2,3,4,5',
  ])('rejects malformed or wrong-dimension dense input %j even when optional', (raw) => {
    expect(() => parseVectorInput(raw, 4, false)).toThrow();
    expect(() => parseVectorInput(raw, 4, true)).toThrow();
  });

  it('parses multi-vector rows in order and requires a selected index', () => {
    expect(parseMultiVectorInput('[[0, -0.2], [0.3, 4e-1]]', 2, 'Invalid multi-vector')).toEqual([
      [0, -0.2],
      [0.3, 0.4],
    ]);
    expect(() => parseMultiVectorInput('[[0, 1]]', undefined, 'Invalid multi-vector')).toThrow(
      'Select a multi-vector index',
    );
  });

  it.each([
    '',
    '{bad',
    '{}',
    'null',
    '[]',
    '[1, 2]',
    '[[]]',
    '[[1, 2], [3]]',
    '[[1, 2, 3]]',
    '[[1, "2"]]',
    '[[null, 2]]',
    '[[true, 2]]',
    '[[[1], 2]]',
    '[[1e309, 2]]',
    '[[1e39, 2]]',
  ])('rejects malformed multi-vector input %j', (raw) => {
    expect(() => parseMultiVectorInput(raw, 2, 'Invalid multi-vector')).toThrow();
  });

  it('builds typed payload filters with explicit absent bounds and no-filter semantics', () => {
    expect(buildPayloadFilter('', 'none', 'acme', '', [])).toBeNull();
    expect(() => buildPayloadFilter('', 'eq', 'acme', '', [])).toThrow(
      'Select an indexed payload attribute',
    );
    expect(buildPayloadFilter('unknown', 'none', 'bad', '', PAYLOAD_INDEXES)).toBeNull();
    expect(buildPayloadFilter('tenant', 'eq', '0042', '', PAYLOAD_INDEXES)).toEqual({
      Eq: { attribute: 'tenant', value: '0042' },
    });
    expect(buildPayloadFilter('tenant', 'eq', ' true ', '', PAYLOAD_INDEXES)).toEqual({
      Eq: { attribute: 'tenant', value: ' true ' },
    });
    expect(buildPayloadFilter('tenant', 'eq', '', '', PAYLOAD_INDEXES)).toEqual({
      Eq: { attribute: 'tenant', value: '' },
    });
    expect(buildPayloadFilter('price', 'eq', '4.2e1', '', PAYLOAD_INDEXES)).toEqual({
      Eq: { attribute: 'price', value: 42 },
    });
    expect(buildPayloadFilter('active', 'booleq', ' TRUE ', '', PAYLOAD_INDEXES)).toEqual({
      BoolEq: { attribute: 'active', value: true },
    });
    expect(buildPayloadFilter('active', 'booleq', 'false', '', PAYLOAD_INDEXES)).toEqual({
      BoolEq: { attribute: 'active', value: false },
    });
    expect(buildPayloadFilter('price', 'range', '10', '500', PAYLOAD_INDEXES)).toEqual({
      Range: { attribute: 'price', min: 10, max: 500 },
    });
    expect(buildPayloadFilter('price', 'range', ' ', '0', PAYLOAD_INDEXES)).toEqual({
      Range: { attribute: 'price', min: null, max: 0 },
    });
    expect(buildPayloadFilter('price', 'range', '0', ' ', PAYLOAD_INDEXES)).toEqual({
      Range: { attribute: 'price', min: 0, max: null },
    });
    expect(buildPayloadFilter('price', 'range', '0', '0', PAYLOAD_INDEXES)).toEqual({
      Range: { attribute: 'price', min: 0, max: 0 },
    });
    expect(buildPayloadFilter('tags', 'tag', 'ml, rag, nvme', '', PAYLOAD_INDEXES)).toEqual({
      TagContainsAny: { attribute: 'tags', tags: ['ml', 'rag', 'nvme'] },
    });
  });

  it.each<[string, PayloadOpKind, string, string]>([
    ['price', 'eq', '', ''],
    ['price', 'eq', 'bad', ''],
    ['price', 'eq', 'Infinity', ''],
    ['price', 'eq', '0x10', ''],
    ['price', 'range', 'bad', '500'],
    ['price', 'range', '10', 'bad'],
    ['price', 'range', '', '1e309'],
    ['price', 'range', '', ''],
    ['price', 'range', '20', '10'],
    ['active', 'booleq', '', ''],
    ['active', 'booleq', 'yes', ''],
    ['active', 'booleq', '1', ''],
    ['active', 'booleq', 'flase', ''],
    ['tags', 'tag', '', ''],
    ['tags', 'tag', 'ml, , rag', ''],
    ['tags', 'tag', 'ml,', ''],
    ['tenant', 'range', '10', '20'],
    ['tenant', 'booleq', 'true', ''],
    ['tenant', 'tag', 'ml', ''],
    ['active', 'eq', 'true', ''],
    ['tags', 'eq', 'ml', ''],
    ['missing', 'eq', '42', ''],
    ['', 'eq', '42', ''],
  ])('rejects invalid payload filter (%s, %s, %j, %j)', (attribute, op, min, max) => {
    expect(() => buildPayloadFilter(attribute, op, min, max, PAYLOAD_INDEXES)).toThrow();
  });

  it('formats attribute summaries and item previews', () => {
    expect(formatAttrSummary(null)).toBe('-');
    expect(formatAttrSummary('plain')).toBe('plain');
    expect(formatAttrSummary(0)).toBe('0');
    expect(formatAttrSummary(false)).toBe('false');
    expect(formatAttrSummary('Null')).toBe('Null');
    expect(formatAttrSummary({ S: 'hello' })).toBe('hello');
    expect(formatAttrSummary({ S: '' })).toBe('');
    expect(formatAttrSummary({ N: '7.0e-2' })).toBe('7.0e-2');
    expect(formatAttrSummary({ Bool: true })).toBe('true');
    expect(formatAttrSummary({ Bool: false })).toBe('false');
    expect(formatAttrSummary({ Ss: ['a', 'b', 'c', 'd', 'e'] })).toBe('[string set(5)]');
    expect(formatAttrSummary({ V: [1, 2, 3] })).toBe('[vec(3)]');
    expect(formatAttrSummary({ SV: [[1, 0.5], [2, 0.25]] })).toBe('[sparse(2)]');
    expect(formatAttrSummary({ MV: [[1]] })).toBe('[mv(1)]');

    expect(formatItemPreview(undefined)).toBe('-');
    expect(formatItemPreview(null)).toBe('-');
    expect(formatItemPreview({})).toBe('-');
    expect(formatItemPreview(Object.create({ inherited: { S: 'hidden' } }))).toBe('-');
    expect(
      formatItemPreview({
        embedding: { V: [0.1] },
        tokens: { MV: [[0.2]] },
        title: { S: 'Doc' },
        score: { N: '10' },
      }),
    ).toBe('embedding=[vec(1)] · tokens=[mv(1)] · title=Doc · score=10');
  });

  it('summarizes large collections and embeddings without accessing elements', () => {
    expect(formatAttrSummary({ B: lengthOnly(Array(65536).fill(255)) })).toBe('[bytes(65536)]');
    expect(formatAttrSummary({ L: lengthOnly(Array(4096).fill({ S: 'document' })) })).toBe(
      '[list(4096)]',
    );
    expect(
      formatAttrSummary({ Ss: lengthOnly(Array.from({ length: 1024 }, (_, i) => `tag${i}`)) }),
    ).toBe('[string set(1024)]');
    expect(formatAttrSummary({ Ns: lengthOnly(['1', '2']) })).toBe('[number set(2)]');
    expect(formatAttrSummary({ Bs: lengthOnly([[1], [2]]) })).toBe('[binary set(2)]');
    expect(formatAttrSummary({ V: lengthOnly(Array(4096).fill(0.25)) })).toBe('[vec(4096)]');
    expect(
      formatAttrSummary({ SV: lengthOnly(Array.from({ length: 1024 }, (_, i) => [i, 0.5])) }),
    ).toBe('[sparse(1024)]');
    expect(formatAttrSummary({ MV: lengthOnly(Array(256).fill(Array(128).fill(0.25))) })).toBe(
      '[mv(256)]',
    );
    expect(formatAttrSummary({ L: [] })).toBe('[list(0)]');
    expect(formatAttrSummary({ B: [] })).toBe('[bytes(0)]');
    const unknown = {
      toJSON: () => {
        throw new Error('Must not serialize unknown objects');
      },
    };
    expect(formatAttrSummary(unknown)).toBe('[object]');
    expect(formatAttrSummary({ S: unknown })).toBe('-');
  });

  it('counts only a bounded prefix of map keys, without reading child values', () => {
    const map = trackRecord(
      Object.fromEntries(
        Array.from({ length: 4096 }, (_, i) => [`field${i}`, { L: [{ S: 'nested' }] }]),
      ),
    );
    expect(formatAttrSummary({ M: map.value })).toBe('[map(32+)]');
    expect(map.enumerated.size).toBe(33);
    expect(map.read.size).toBe(0);
    expect(formatAttrSummary({ M: {} })).toBe('[map(0)]');
    expect(
      formatAttrSummary({
        M: Object.fromEntries(Array.from({ length: 32 }, (_, i) => [`field${i}`, { S: 'value' }])),
      }),
    ).toBe('[map(32)]');
  });

  it('stops enumeration and value reads after the first four attributes', () => {
    const item = trackRecord(
      Object.fromEntries(Array.from({ length: 4096 }, (_, i) => [`field${i}`, { N: String(i) }])),
    );
    expect(formatItemPreview(item.value)).toBe('field0=0 · field1=1 · field2=2 · field3=3');
    expect([...item.enumerated]).toEqual(['field0', 'field1', 'field2', 'field3']);
    expect([...item.read]).toEqual(['field0', 'field1', 'field2', 'field3']);
  });

  it('caps scalar and name lengths, preserves Unicode pairs, and stops on the overall budget', () => {
    expect(formatAttrSummary({ S: 'a'.repeat(80) })).toBe('a'.repeat(80));
    expect(formatAttrSummary({ S: 'a'.repeat(400000) })).toBe(`${'a'.repeat(79)}…`);
    expect(formatAttrSummary('😀'.repeat(80))).toBe(`${'😀'.repeat(39)}…`);
    expect(formatItemPreview({ ['k'.repeat(32)]: { Bool: false } })).toBe(
      `${'k'.repeat(32)}=false`,
    );
    expect(formatItemPreview({ ['k'.repeat(4096)]: { S: 'x' } })).toBe(`${'k'.repeat(31)}…=x`);

    const names = ['a', 'b', 'c', 'd'].map((char) => char.repeat(4096));
    const item = trackRecord(Object.fromEntries(names.map((name) => [name, { S: 'x'.repeat(4096) }])));
    const preview = formatItemPreview(item.value);
    expect(preview.length).toBe(256);
    expect(preview.endsWith('…')).toBe(true);
    expect([...item.enumerated]).toEqual(names.slice(0, 3));
    expect([...item.read]).toEqual(names.slice(0, 3));
  });
});

it.each(['admin', 'user'] as const)(
  '%s workbench renders bounded previews of large results only on the current page',
  async (kind) => {
    vi.clearAllMocks();
    const user = userEvent.setup();
    const map = trackRecord(
      Object.fromEntries(Array.from({ length: 4096 }, (_, i) => [`field${i}`, { S: 'document' }])),
    );
    const attributes = [
      { binary: { B: lengthOnly(Array(65536).fill(255)) } },
      { list: { L: lengthOnly(Array(4096).fill({ S: 'document' })) } },
      { document: { M: map.value } },
      { embedding: { V: lengthOnly(Array(4096).fill(0.25)) } },
      { tokens: { MV: lengthOnly(Array(256).fill(Array(128).fill(0.25))) } },
      { active: { Bool: false } },
    ];
    const tracked = attributes.map((attr, i) =>
      trackRecord({ title: { S: `Result ${i + 1}` }, ...attr }),
    );
    const items = makeHits(6).map((hit, i) => ({ ...hit, item: tracked[i].value }));
    const search = kind === 'admin' ? api.hybridSearchTable : api.userHybridSearchTable;
    vi.mocked(search).mockResolvedValueOnce({
      table: SAMPLE_TABLE.name,
      table_id: SAMPLE_TABLE.table_id,
      items,
      plan: null,
    });
    wrap(
      kind === 'admin' ? (
        <VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />
      ) : (
        <VectorHybridWorkbench
          activeTable={SAMPLE_TABLE}
          tableEndpoint="https://table.gamja.local"
          csrfToken="csrf-user"
          branchRequestOptions={undefined}
        />
      ),
    );
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('title=Result 1 · binary=[bytes(65536)]')).toBeInTheDocument();
    expect(screen.getByText('title=Result 2 · list=[list(4096)]')).toBeInTheDocument();
    expect(screen.getByText('title=Result 3 · document=[map(32+)]')).toBeInTheDocument();
    expect(screen.getByText('title=Result 4 · embedding=[vec(4096)]')).toBeInTheDocument();
    expect(screen.getByText('title=Result 5 · tokens=[mv(256)]')).toBeInTheDocument();
    expect(screen.getByText('1-5 / 6')).toBeInTheDocument();
    expect(map.enumerated.size).toBe(33);
    expect(map.read.size).toBe(0);
    expect(tracked[5].read.size).toBe(0);
    expect(tracked[5].enumerated.size).toBe(0);
    for (const row of tracked.slice(0, 5)) {
      expect(row.enumerated.size).toBe(2);
      expect(row.read.size).toBe(2);
    }

    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('title=Result 6 · active=false')).toBeInTheDocument();
    expect(screen.queryByText('title=Result 1 · binary=[bytes(65536)]')).not.toBeInTheDocument();
    expect(screen.getByText('6-6 / 6')).toBeInTheDocument();
    expect([...tracked[5].read]).toEqual(['title', 'active']);
    expect(search).toHaveBeenCalledTimes(1);
    expect(vi.mocked(search).mock.calls[0][1]).toMatchObject({ include_item: true });
  },
);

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
    expect(screen.getByRole('combobox', { name: 'Payload filter operator' })).toHaveTextContent(
      'No filter',
    );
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
    fireEvent.change(input, { target: { value: '0.5, 0.6, 0.7, 0.8' } });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
    fireEvent.change(input, { target: { value: '0.1, 0.2, 0.3, 0.4' } });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    fireEvent.change(input, { target: { value: '0.5, 0.6, 0.7, 0.8' } });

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

  it('invalidates a pending no-filter query on an explicit payload attribute edit', async () => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    const search = vi.mocked(api.hybridSearchTable);
    search.mockReturnValueOnce(pending.promise);
    wrap(<VectorWorkbench tables={[tableWithPayloads]} csrfToken="csrf-admin" />);
    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    expect(search.mock.calls[0][1].payload_filter).toBeNull();
    const signal = search.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);

    await user.click(screen.getByRole('combobox', { name: 'Payload attribute' }));
    await user.click(await screen.findByRole('option', { name: 'category (Keyword)' }));
    expect(signal?.aborted).toBe(true);
    await act(async () =>
      pending.resolve({
        table: tableWithPayloads.name,
        table_id: tableWithPayloads.table_id,
        items: makeHits(1),
        plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
      }),
    );
    expect(run).toBeEnabled();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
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
        { ...branchOpts, signal: expect.any(AbortSignal) },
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
        branchRequestOptions={undefined}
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
            branchRequestOptions={undefined}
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

  function userWorkbench(
    activeTable = SAMPLE_TABLE,
    branchRequestOptions: ValidatedBranchOptions = undefined,
  ) {
    return (
      <TooltipProvider>
        <NotificationProvider>
          <VectorHybridWorkbench
            activeTable={activeTable}
            tableEndpoint="https://table.gamja.local"
            csrfToken="csrf-user"
            branchRequestOptions={branchRequestOptions}
          />
        </NotificationProvider>
      </TooltipProvider>
    );
  }

  const searchResponse: HybridSearchResponse = {
    table: SAMPLE_TABLE.name,
    table_id: SAMPLE_TABLE.table_id,
    items: makeHits(1),
    plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
  };

  it('hides completed hits and plans on edits, edit-and-revert, and a failed replacement', async () => {
    const user = userEvent.setup();
    const failed = deferredSearch();
    const search = vi.mocked(api.userHybridSearchTable);
    search.mockResolvedValueOnce(searchResponse).mockReturnValueOnce(failed.promise);
    render(userWorkbench());

    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    expect(await screen.findByText('doc#1')).toBeInTheDocument();
    expect(screen.getByText('IvfRaBitQ4')).toBeInTheDocument();

    const topK = screen.getByRole('spinbutton');
    fireEvent.change(topK, { target: { value: '20' } });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();

    fireEvent.change(topK, { target: { value: '10' } });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();

    await user.click(run);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    await act(async () => failed.reject(new api.ApiError(500)));
    expect(screen.getByText('Search failed (500)')).toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();

    await user.click(screen.getByRole('switch', { name: 'Explain plan' }));
    expect(screen.queryByText('Search failed (500)')).not.toBeInTheDocument();
  });

  it('cancels an invalid dense edit and ignores its late success while a replacement is pending', async () => {
    const user = userEvent.setup();
    const first = deferredSearch();
    const second = deferredSearch();
    const search = vi.mocked(api.userHybridSearchTable);
    search.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    render(userWorkbench());

    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    const signal = search.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);

    const input = screen.getByDisplayValue('0.1, 0.2, 0.3, 0.4');
    fireEvent.change(input, { target: { value: 'bad' } });
    expect(signal?.aborted).toBe(true);
    expect(run).toBeEnabled();
    await user.click(run);
    expect(
      await screen.findByText('Dense vector element 1 must be a finite number'),
    ).toBeInTheDocument();
    expect(search).toHaveBeenCalledTimes(1);

    fireEvent.change(input, { target: { value: '0.5, 0.6, 0.7, 0.8' } });
    expect(
      screen.queryByText('Dense vector element 1 must be a finite number'),
    ).not.toBeInTheDocument();
    await user.click(run);
    expect(search.mock.calls[1][3]?.signal?.aborted).toBe(false);

    await act(async () => first.resolve(searchResponse));
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
    expect(run).toBeDisabled();

    await act(async () =>
      second.resolve({ ...searchResponse, items: makeHits(2).slice(1), plan: null }),
    );
    expect(screen.getByText('doc#2')).toBeInTheDocument();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(run).toBeEnabled();
  });

  it.each([
    'mode',
    'dense index',
    'top-k',
    'sparse text',
    'payload operator',
    'payload attribute',
    'payload minimum',
    'payload maximum',
    'explain',
    'multi-vector index',
    'multi-vector input',
  ] as const)('aborts an in-flight search on %s edit', async (field) => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    const multi = field === 'multi-vector index' || field === 'multi-vector input';
    const search = vi.mocked(multi ? api.userMultiVecSearchTable : api.userHybridSearchTable);
    search.mockReturnValueOnce(pending.promise);
    const table = {
      ...SAMPLE_TABLE,
      vector_indexes: [
        ...SAMPLE_TABLE.vector_indexes,
        { ...SAMPLE_TABLE.vector_indexes[0], name: 'other_dense' },
      ],
      multi_vector_indexes: [
        ...SAMPLE_TABLE.multi_vector_indexes,
        { ...SAMPLE_TABLE.multi_vector_indexes[0], name: 'other_multi' },
      ],
      payload_indexes: PAYLOAD_INDEXES,
    };
    render(userWorkbench(table));
    async function select(label: string, option: string | RegExp) {
      await user.click(screen.getByRole('combobox', { name: label }));
      await user.click(await screen.findByRole('option', { name: option }));
    }

    if (multi) await select('Vector query mode', 'ColBERT MaxSim');
    if (field === 'sparse text') await select('Vector query mode', 'Hybrid BM25 + RRF');
    if (field.startsWith('payload ') && field !== 'payload operator') {
      await select('Payload filter operator', 'Range');
      fireEvent.change(screen.getByPlaceholderText('Payload attribute'), {
        target: { value: 'price' },
      });
      fireEvent.change(screen.getByPlaceholderText('Min value'), { target: { value: '10' } });
      fireEvent.change(screen.getByPlaceholderText('Max value'), { target: { value: '20' } });
    }

    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    const signal = search.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);

    switch (field) {
      case 'mode':
        await select('Vector query mode', 'ColBERT MaxSim');
        break;
      case 'dense index':
        await select('Dense index', /other_dense/);
        break;
      case 'top-k':
        fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '30' } });
        break;
      case 'sparse text':
        fireEvent.change(screen.getByDisplayValue('nvme latency'), { target: { value: 'ssd' } });
        break;
      case 'payload operator':
        await select('Payload filter operator', 'Eq');
        break;
      case 'payload attribute':
        fireEvent.change(screen.getByPlaceholderText('Payload attribute'), {
          target: { value: 'tenant' },
        });
        break;
      case 'payload minimum':
        fireEvent.change(screen.getByPlaceholderText('Min value'), { target: { value: '12' } });
        break;
      case 'payload maximum':
        fireEvent.change(screen.getByPlaceholderText('Max value'), { target: { value: '18' } });
        break;
      case 'explain':
        await user.click(screen.getByRole('switch', { name: 'Explain plan' }));
        break;
      case 'multi-vector index':
        await select('Multi-vector index', /other_multi/);
        break;
      case 'multi-vector input':
        fireEvent.change(screen.getByDisplayValue('[[0.1, 0.2], [0.3, 0.4]]'), {
          target: { value: '[]' },
        });
        break;
    }
    expect(signal?.aborted).toBe(true);
    expect(run).toBeEnabled();

    // Even a transport that rejects after cancellation must not surface a stale error.
    await act(async () => pending.reject(new api.ApiError(429)));
    expect(screen.queryByText('Search failed (429)')).not.toBeInTheDocument();
    expect(run).toBeEnabled();
  });

  it.each(['table', 'table identity', 'branch', 'as-of', 'invalid branch input'] as const)(
    'aborts pending work when the %s selection changes',
    async (selection) => {
      const user = userEvent.setup();
      const pending = deferredSearch();
      const search = vi.mocked(api.userHybridSearchTable);
      search.mockReturnValueOnce(pending.promise);
      const branchOpts = { branchName: 'exp-rag', asOfMs: 1_700_000_000_000 };
      const { rerender } = render(userWorkbench(SAMPLE_TABLE, branchOpts));
      const run = screen.getByRole('button', { name: 'Run Search' });
      await user.click(run);
      const options = search.mock.calls[0][3];
      expect(options).toEqual({ ...branchOpts, signal: expect.any(AbortSignal) });
      expect(options?.signal?.aborted).toBe(false);

      const table =
        selection === 'table'
          ? { ...SAMPLE_TABLE, name: 'other_rag', table_id: 2 }
          : selection === 'table identity'
            ? { ...SAMPLE_TABLE, table_id: 2 }
            : SAMPLE_TABLE;
      const nextOptions =
        selection === 'branch'
          ? { ...branchOpts, branchName: 'other-branch' }
          : selection === 'as-of'
            ? { ...branchOpts, asOfMs: branchOpts.asOfMs + 1 }
            : selection === 'invalid branch input'
              ? null
              : branchOpts;
      rerender(userWorkbench(table, nextOptions));
      expect(options?.signal?.aborted).toBe(true);
      await act(async () => pending.resolve(searchResponse));
      expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
      expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
      if (nextOptions === null) {
        expect(run).toBeDisabled();
        // Even a programmatic form submit must not dispatch an invalid branch.
        fireEvent.submit(run.closest('form')!);
        expect(search).toHaveBeenCalledTimes(1);
      } else {
        expect(run).toBeEnabled();
      }
    },
  );

  it.each(['hybrid', 'multi-vector'] as const)('aborts a pending %s search on unmount', async (kind) => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    const search = vi.mocked(
      kind === 'hybrid' ? api.userHybridSearchTable : api.userMultiVecSearchTable,
    );
    search.mockReturnValueOnce(pending.promise);
    const { unmount } = render(userWorkbench());
    if (kind === 'multi-vector') {
      await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
      await user.click(await screen.findByRole('option', { name: 'ColBERT MaxSim' }));
    }
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    const signal = search.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);
    unmount();
    expect(signal?.aborted).toBe(true);
    await act(async () => pending.resolve(searchResponse));
  });

  it('retains selected indices, filters, pending work and results on same-query metadata refresh', async () => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    const replacement = deferredSearch();
    const search = vi.mocked(api.userHybridSearchTable);
    search.mockReturnValueOnce(pending.promise).mockReturnValueOnce(replacement.promise);
    const table = {
      ...SAMPLE_TABLE,
      vector_indexes: [
        ...SAMPLE_TABLE.vector_indexes,
        { ...SAMPLE_TABLE.vector_indexes[0], name: 'other_dense' },
      ],
      payload_indexes: PAYLOAD_INDEXES,
    };
    const branchOpts = { branchName: 'exp-rag', asOfMs: 1_700_000_000_000 };
    const { rerender } = render(userWorkbench(table, branchOpts));
    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'Hybrid BM25 + RRF' }));
    await user.click(screen.getByRole('combobox', { name: 'Dense index' }));
    await user.click(await screen.findByRole('option', { name: /other_dense/ }));
    await user.click(screen.getByRole('combobox', { name: 'Payload filter operator' }));
    await user.click(await screen.findByRole('option', { name: 'Eq' }));
    fireEvent.change(screen.getByPlaceholderText('Payload attribute'), {
      target: { value: 'price' },
    });
    fireEvent.change(screen.getByPlaceholderText('Value'), { target: { value: '42' } });
    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    const signal = search.mock.calls[0][3]?.signal;

    const refresh = {
      ...table,
      vector_indexes: table.vector_indexes.map((index) => ({ ...index })),
      sparse_indexes: [
        { ...table.sparse_indexes[0], name: 'new_sparse' },
        ...table.sparse_indexes,
      ],
      payload_indexes: table.payload_indexes.map((index) => ({ ...index })),
    };
    rerender(userWorkbench(refresh, { ...branchOpts }));
    expect(signal?.aborted).toBe(false);
    expect(run).toBeDisabled();
    await act(async () => pending.resolve({ ...searchResponse, items: makeHits(6) }));
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('doc#6')).toBeInTheDocument();

    rerender(userWorkbench({ ...refresh, metrics: { ...refresh.metrics } }, { ...branchOpts }));
    expect(screen.getByText('doc#6')).toBeInTheDocument();
    expect(screen.getByText('IvfRaBitQ4')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Dense index' })).toHaveTextContent('other_dense');
    expect(screen.getByPlaceholderText('Payload attribute')).toHaveValue('price');
    expect(run).toBeEnabled();
    expect(search).toHaveBeenCalledTimes(1);

    await user.click(run);
    expect(screen.queryByText('doc#6')).not.toBeInTheDocument();
    expect(search).toHaveBeenLastCalledWith(
      table.name,
      expect.objectContaining({
        dense_index: 'other_dense',
        sparse_index: 'bm25_idx',
        payload_filter: { Eq: { attribute: 'price', value: 42 } },
      }),
      'csrf-user',
      { ...branchOpts, signal: expect.any(AbortSignal) },
    );
    const replacementSignal = search.mock.calls[1][3]?.signal;
    rerender(userWorkbench({ ...refresh, vector_indexes: SAMPLE_TABLE.vector_indexes }, branchOpts));
    expect(replacementSignal?.aborted).toBe(true);
    expect(screen.getByRole('combobox', { name: 'Dense index' })).toHaveTextContent('vec_idx');
    await act(async () => replacement.resolve(searchResponse));
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
  });

  it('preserves valid no-filter results when a metadata refresh leaves a hidden raw attribute unchanged', async () => {
    const user = userEvent.setup();
    vi.mocked(api.userHybridSearchTable).mockResolvedValueOnce(searchResponse);
    const { rerender } = render(userWorkbench());

    const operator = screen.getByRole('combobox', { name: 'Payload filter operator' });
    await user.click(operator);
    await user.click(await screen.findByRole('option', { name: 'Eq' }));
    fireEvent.change(screen.getByPlaceholderText('Payload attribute'), {
      target: { value: 'not_indexed' },
    });
    await user.click(operator);
    await user.click(await screen.findByRole('option', { name: 'No filter' }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('doc#1')).toBeInTheDocument();

    rerender(userWorkbench({ ...SAMPLE_TABLE }));
    expect(screen.getByText('doc#1')).toBeInTheDocument();
    await user.click(operator);
    await user.click(await screen.findByRole('option', { name: 'Eq' }));
    expect(screen.getByPlaceholderText('Payload attribute')).toHaveValue('not_indexed');
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
  });

  it('preserves the selected multi-vector index on metadata refresh and invalidates a dimension change', async () => {
    const user = userEvent.setup();
    const search = vi.mocked(api.userMultiVecSearchTable);
    search.mockResolvedValueOnce(searchResponse);
    const otherIndex = { ...SAMPLE_TABLE.multi_vector_indexes[0], name: 'other_multi' };
    const table = {
      ...SAMPLE_TABLE,
      multi_vector_indexes: [...SAMPLE_TABLE.multi_vector_indexes, otherIndex],
    };
    const { rerender } = render(userWorkbench(table));
    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'ColBERT MaxSim' }));
    await user.click(screen.getByRole('combobox', { name: 'Multi-vector index' }));
    await user.click(await screen.findByRole('option', { name: /other_multi/ }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('doc#1')).toBeInTheDocument();

    rerender(
      userWorkbench({
        ...table,
        multi_vector_indexes: table.multi_vector_indexes.map((index) => ({ ...index })),
      }),
    );
    expect(screen.getByText('doc#1')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Multi-vector index' })).toHaveTextContent('other_multi');

    rerender(
      userWorkbench({
        ...table,
        multi_vector_indexes: [
          ...SAMPLE_TABLE.multi_vector_indexes,
          { ...otherIndex, dimensions: 3 },
        ],
      }),
    );
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Multi-vector index' })).toHaveTextContent('other_multi');
  });

  it('renders no payload attribute control when filter is inactive and exactly one when active across modes', async () => {
    const user = userEvent.setup();
    const tableWithPayloads: TableOverviewView = {
      ...SAMPLE_TABLE,
      payload_indexes: [
        ...SAMPLE_TABLE.payload_indexes,
        { name: 'category_idx', attribute: 'category', field_type: 'Keyword' },
      ],
    };
    const response = {
      table: tableWithPayloads.name,
      table_id: tableWithPayloads.table_id,
      items: [],
      plan: null,
    };
    vi.mocked(api.userHybridSearchTable).mockResolvedValue(response);

    wrap(
      <VectorHybridWorkbench
        activeTable={tableWithPayloads}
        tableEndpoint="https://table.gamja.local"
        csrfToken="csrf-user"
        branchRequestOptions={undefined}
      />,
    );

    const operator = screen.getByRole('combobox', { name: 'Payload filter operator' });
    const run = screen.getByRole('button', { name: 'Run Search' });

    // Inactive filter in Dense mode: zero attribute inputs (no duplicate "tenant" field).
    expect(operator).toHaveTextContent('No filter');
    expect(screen.queryByPlaceholderText('tenant')).not.toBeInTheDocument();
    expect(screen.queryAllByPlaceholderText('Payload attribute')).toHaveLength(0);
    expect(screen.queryAllByRole('textbox', { name: 'Payload attribute' })).toHaveLength(0);

    await user.click(run);
    expect(api.userHybridSearchTable).toHaveBeenLastCalledWith(
      tableWithPayloads.name,
      expect.objectContaining({ payload_filter: null }),
      'csrf-user',
      { signal: expect.any(AbortSignal) },
    );

    // Enable filter in Dense mode: exactly one editable attribute input.
    await user.click(operator);
    await user.click(await screen.findByRole('option', { name: 'Eq' }));
    expect(screen.queryByPlaceholderText('tenant')).not.toBeInTheDocument();
    const attrInputs = screen.getAllByRole('textbox', { name: 'Payload attribute' });
    expect(attrInputs).toHaveLength(1);
    expect(attrInputs[0]).toBeEnabled();
    expect(attrInputs[0]).toHaveValue('tenant');

    fireEvent.change(attrInputs[0], { target: { value: 'category' } });
    fireEvent.change(screen.getByPlaceholderText('Value'), { target: { value: 'docs' } });
    await user.click(run);
    expect(api.userHybridSearchTable).toHaveBeenLastCalledWith(
      tableWithPayloads.name,
      expect.objectContaining({
        payload_filter: { Eq: { attribute: 'category', value: 'docs' } },
      }),
      'csrf-user',
      { signal: expect.any(AbortSignal) },
    );

    // Switching across modes while active keeps exactly one attribute input with the same value.
    for (const mode of ['Hybrid BM25 + RRF', 'ColBERT MaxSim', 'Dense RaBitQ4']) {
      await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
      await user.click(await screen.findByRole('option', { name: mode }));
      expect(screen.queryByPlaceholderText('tenant')).not.toBeInTheDocument();
      const modeAttrInputs = screen.getAllByRole('textbox', { name: 'Payload attribute' });
      expect(modeAttrInputs).toHaveLength(1);
      expect(modeAttrInputs[0]).toHaveValue('category');
    }

    // Deactivating the filter hides the attribute control again and submits payload_filter: null.
    await user.click(operator);
    await user.click(await screen.findByRole('option', { name: 'No filter' }));
    expect(screen.queryByPlaceholderText('tenant')).not.toBeInTheDocument();
    expect(screen.queryAllByRole('textbox', { name: 'Payload attribute' })).toHaveLength(0);

    await user.click(run);
    expect(api.userHybridSearchTable).toHaveBeenLastCalledWith(
      tableWithPayloads.name,
      expect.objectContaining({ payload_filter: null }),
      'csrf-user',
      { signal: expect.any(AbortSignal) },
    );
  });
});

describe.each(['admin', 'user'] as const)('%s workbench metadata defaults', (kind) => {
  const search = vi.mocked(kind === 'admin' ? api.hybridSearchTable : api.userHybridSearchTable);

  beforeEach(() => {
    vi.clearAllMocks();
  });

  function workbench(table: TableOverviewView) {
    return (
      <TooltipProvider>
        <NotificationProvider>
          {kind === 'admin' ? (
            <VectorWorkbench tables={[table]} csrfToken="csrf-admin" />
          ) : (
            <VectorHybridWorkbench
              activeTable={table}
              tableEndpoint="https://table.gamja.local"
              csrfToken="csrf-user"
              branchRequestOptions={undefined}
            />
          )}
        </NotificationProvider>
      </TooltipProvider>
    );
  }

  it.each([
    ['sparse_indexes', 'pending'],
    ['sparse_indexes', 'completed'],
    ['multi_vector_indexes', 'pending'],
    ['multi_vector_indexes', 'completed'],
    ['payload_indexes', 'pending'],
    ['payload_indexes', 'completed'],
  ] as const)('preserves a %s initialization during a %s dense query', async (indexes, stage) => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    search.mockReturnValueOnce(pending.promise);

    const table = { ...SAMPLE_TABLE, [indexes]: [] };
    const { rerender } = render(workbench(table));
    const run = screen.getByRole('button', { name: 'Run Search' });
    await user.click(run);
    expect(search).toHaveBeenCalledTimes(1);
    expect(search.mock.calls[0][1]).toMatchObject({
      dense_index: 'vec_idx',
      sparse_index: null,
      payload_filter: null,
    });
    const signal = search.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);
    expect(run).toBeDisabled();

    async function completeAndPaginate() {
      await act(async () =>
        pending.resolve({
          table: table.name,
          table_id: table.table_id,
          items: makeHits(6),
          plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
        }),
      );
      expect(screen.getByText('doc#1')).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Next page' }));
      expect(screen.getByText('doc#6')).toBeInTheDocument();
    }

    if (stage === 'completed') await completeAndPaginate();

    rerender(workbench({ ...table, [indexes]: SAMPLE_TABLE[indexes] }));
    expect(signal?.aborted).toBe(false);
    if (stage === 'pending') {
      expect(run).toBeDisabled();
      await completeAndPaginate();
    }
    expect(screen.getByText('doc#6')).toBeInTheDocument();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.getByText('IvfRaBitQ4')).toBeInTheDocument();
    expect(run).toBeEnabled();
    expect(search).toHaveBeenCalledTimes(1);

    // The metadata still initializes the control for its next use.
    if (indexes === 'payload_indexes') {
      await user.click(screen.getByRole('combobox', { name: 'Payload filter operator' }));
      await user.click(await screen.findByRole('option', { name: 'Eq' }));
      if (kind === 'admin') {
        expect(screen.getByRole('combobox', { name: 'Payload attribute' })).toHaveTextContent('tenant');
      } else {
        expect(screen.getByPlaceholderText('Payload attribute')).toHaveValue('tenant');
      }
    } else {
      const mode =
        indexes === 'multi_vector_indexes'
          ? 'ColBERT MaxSim'
          : kind === 'admin'
            ? 'BM25 RRF'
            : 'Hybrid BM25 + RRF';
      await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
      await user.click(await screen.findByRole('option', { name: mode }));
      if (indexes === 'sparse_indexes') {
        expect(screen.getByText(/bm25_idx/)).toBeInTheDocument();
      } else {
        expect(screen.getByRole('combobox', { name: 'Multi-vector index' })).toHaveTextContent(
          'colbert_idx',
        );
      }
    }
    expect(screen.queryByText('doc#6')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
  });
});

describe.each(['admin', 'user'] as const)(
  '%s workbench rejects malformed queries before requests',
  (kind) => {
    const table: TableOverviewView = {
      ...SAMPLE_TABLE,
      vector_indexes: [
        ...SAMPLE_TABLE.vector_indexes,
        { ...SAMPLE_TABLE.vector_indexes[0], name: 'dense_3', dimension: 3 },
      ],
      multi_vector_indexes: [
        ...SAMPLE_TABLE.multi_vector_indexes,
        { ...SAMPLE_TABLE.multi_vector_indexes[0], name: 'multi_3', dimensions: 3 },
      ],
      payload_indexes: PAYLOAD_INDEXES,
    };
    const hybridSearch = kind === 'admin' ? api.hybridSearchTable : api.userHybridSearchTable;
    const multiSearch = kind === 'admin' ? api.multiVecSearchTable : api.userMultiVecSearchTable;
    const response = { table: table.name, table_id: table.table_id, items: [], plan: null };

    beforeEach(() => {
      vi.clearAllMocks();
      vi.mocked(hybridSearch).mockResolvedValue(response);
      vi.mocked(multiSearch).mockResolvedValue(response);
    });

    function renderWorkbench() {
      if (kind === 'admin') {
        wrap(<VectorWorkbench tables={[table]} csrfToken="csrf-admin" />);
      } else {
        wrap(
          <VectorHybridWorkbench
            activeTable={table}
            tableEndpoint="https://table.gamja.local"
            csrfToken="csrf-user"
            branchRequestOptions={undefined}
          />,
        );
      }
    }

    async function select(
      user: ReturnType<typeof userEvent.setup>,
      label: string,
      option: string | RegExp,
    ) {
      await user.click(screen.getByRole('combobox', { name: label }));
      await user.click(await screen.findByRole('option', { name: option }));
    }

    it('enforces the selected dense dimension and permits only an explicitly blank BM25 dense leg', async () => {
      const user = userEvent.setup();
      renderWorkbench();
      await select(user, 'Dense index', /dense_3/);
      const input = screen.getByDisplayValue('0.1, 0.2, 0.3, 0.4');
      const run = screen.getByRole('button', { name: 'Run Search' });

      for (const [value, error] of [
        [' ', 'Dense vector is required'],
        ['1, typo, 3', 'Dense vector element 2 must be a finite number'],
        ['1,,3', 'Dense vector element 2 must be a finite number'],
        ['1,2,3,4', 'Dense vector must contain exactly 3 numbers'],
      ]) {
        fireEvent.change(input, { target: { value } });
        await user.click(run);
        expect(await screen.findByText(error)).toBeInTheDocument();
        expect(hybridSearch).not.toHaveBeenCalled();
      }

      fireEvent.change(input, { target: { value: '1, 0, -3e-1' } });
      await user.click(run);
      expect(hybridSearch).toHaveBeenCalledTimes(1);
      expect(vi.mocked(hybridSearch).mock.calls[0][1]).toMatchObject({
        dense_index: 'dense_3',
        dense_vector: [1, 0, -0.3],
      });

      await select(user, 'Vector query mode', kind === 'admin' ? 'BM25 RRF' : 'Hybrid BM25 + RRF');
      fireEvent.change(input, { target: { value: 'bad' } });
      await user.click(run);
      expect(
        await screen.findByText('Dense vector element 1 must be a finite number'),
      ).toBeInTheDocument();
      expect(hybridSearch).toHaveBeenCalledTimes(1);

      fireEvent.change(input, { target: { value: ' ' } });
      await user.click(run);
      expect(hybridSearch).toHaveBeenCalledTimes(2);
      expect(vi.mocked(hybridSearch).mock.calls[1][1]).toMatchObject({
        dense_index: null,
        dense_vector: null,
        sparse_index: 'bm25_idx',
        text_query: 'nvme latency',
      });
    });

    it('checks every multi-vector row against the selected dimensions', async () => {
      const user = userEvent.setup();
      renderWorkbench();
      await select(user, 'Vector query mode', 'ColBERT MaxSim');
      await select(user, 'Multi-vector index', /multi_3/);
      const input = screen.getByDisplayValue('[[0.1, 0.2], [0.3, 0.4]]');
      const run = screen.getByRole('button', { name: 'Run Search' });

      for (const [value, error] of [
        ['[[1, 2, 3], [4, 5]]', 'Multi-vector row 2 must contain exactly 3 numbers'],
        ['[[1, 2, 3], [4, "5", 6]]', 'Multi-vector row 2 must contain only finite vector elements'],
      ]) {
        fireEvent.change(input, { target: { value } });
        await user.click(run);
        expect(await screen.findByText(error)).toBeInTheDocument();
        expect(multiSearch).not.toHaveBeenCalled();
      }

      fireEvent.change(input, { target: { value: '[[1, 0, -2], [3, 4, 5]]' } });
      await user.click(run);
      expect(multiSearch).toHaveBeenCalledTimes(1);
      expect(vi.mocked(multiSearch).mock.calls[0][1]).toMatchObject({
        index_name: 'multi_3',
        query_vectors: [[1, 0, -2], [3, 4, 5]],
      });
    });

    it('validates filter types and preserves keyword text rather than guessing its type', async () => {
      const user = userEvent.setup();
      renderWorkbench();
      const selectAttribute = async (attribute: string, fieldType: string) => {
        if (kind === 'admin') {
          await select(user, 'Payload attribute', `${attribute} (${fieldType})`);
        } else {
          fireEvent.change(screen.getByPlaceholderText('Payload attribute'), {
            target: { value: attribute },
          });
        }
      };
      const valueInput = () =>
        screen.getByPlaceholderText(kind === 'admin' ? 'acme / 100 / true' : 'Value');
      const run = screen.getByRole('button', { name: 'Run Search' });

      await select(user, 'Payload filter operator', 'Eq');
      await selectAttribute('price', 'Numeric');
      fireEvent.change(valueInput(), { target: { value: 'oops' } });
      await user.click(run);
      expect(await screen.findByText('Payload value must be a finite number')).toBeInTheDocument();
      expect(hybridSearch).not.toHaveBeenCalled();

      await select(user, 'Payload filter operator', 'Range');
      const min = screen.getByPlaceholderText(kind === 'admin' ? 'acme / 100 / true' : 'Min value');
      const max = screen.getByPlaceholderText(kind === 'admin' ? '500' : 'Max value');
      fireEvent.change(min, { target: { value: 'bad' } });
      fireEvent.change(max, { target: { value: '20' } });
      await user.click(run);
      expect(await screen.findByText('Payload minimum must be a finite number')).toBeInTheDocument();
      expect(hybridSearch).not.toHaveBeenCalled();

      fireEvent.change(min, { target: { value: '' } });
      await user.click(run);
      expect(hybridSearch).toHaveBeenCalledTimes(1);
      expect(vi.mocked(hybridSearch).mock.calls[0][1]).toMatchObject({
        payload_filter: { Range: { attribute: 'price', min: null, max: 20 } },
      });

      await select(user, 'Payload filter operator', 'BoolEq');
      await selectAttribute('active', 'Bool');
      fireEvent.change(valueInput(), { target: { value: 'flase' } });
      await user.click(run);
      expect(await screen.findByText('Payload boolean must be true or false')).toBeInTheDocument();
      expect(hybridSearch).toHaveBeenCalledTimes(1);

      fireEvent.change(valueInput(), { target: { value: 'false' } });
      await user.click(run);
      expect(hybridSearch).toHaveBeenCalledTimes(2);
      expect(vi.mocked(hybridSearch).mock.calls[1][1]).toMatchObject({
        payload_filter: { BoolEq: { attribute: 'active', value: false } },
      });

      await select(user, 'Payload filter operator', 'Eq');
      await selectAttribute('tenant', 'Keyword');
      fireEvent.change(valueInput(), { target: { value: '0042' } });
      await user.click(run);
      expect(hybridSearch).toHaveBeenCalledTimes(3);
      expect(vi.mocked(hybridSearch).mock.calls[2][1]).toMatchObject({
        payload_filter: { Eq: { attribute: 'tenant', value: '0042' } },
      });
    });
  },
);
