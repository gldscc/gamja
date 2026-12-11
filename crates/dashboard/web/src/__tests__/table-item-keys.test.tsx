import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { PropsWithChildren } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { TableItemsPanel } from '@/components/user/tables/TableItemsPanel';
import * as api from '@/lib/api';
import type { TableItemRecord, TableOverviewView } from '@/lib/types';
import { SAMPLE_TABLE } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    deleteUserTableItem: vi.fn(),
    updateUserTableItem: vi.fn(),
    putUserTableItem: vi.fn(),
  };
});

function Providers({ children }: PropsWithChildren) {
  return (
    <TooltipProvider>
      <NotificationProvider>{children}</NotificationProvider>
    </TooltipProvider>
  );
}

function renderPanel(table: TableOverviewView, items: TableItemRecord[]) {
  const onRunQuery = vi.fn().mockResolvedValue(undefined);
  render(
    <TableItemsPanel
      activeTable={table}
      csrfToken="csrf-user"
      locale="en"
      branchRequestOptions={undefined}
      items={items}
      itemsLoading={false}
      itemMode="scan"
      onItemModeChange={vi.fn()}
      queryPk=""
      onQueryPkChange={vi.fn()}
      querySk=""
      onQuerySkChange={vi.fn()}
      itemPage={1}
      onItemPageChange={vi.fn()}
      onRunQuery={onRunQuery}
    />,
    { wrapper: Providers },
  );
  return { onRunQuery };
}

describe('TableItemsPanel and TableItemDialogs schema-aware key formatting', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.deleteUserTableItem).mockResolvedValue({ ok: true });
    vi.mocked(api.updateUserTableItem).mockResolvedValue({ ok: true });
  });

  it.each([
    {
      label: 'pk + custom sort key',
      partition_key: { name: 'pk', kind: 'S' },
      sort_key: { name: 'version', kind: 'S' },
      items: [
        { pk: 'doc#1', version: 'v1', body: 'first' },
        { pk: 'doc#1', version: 'v2', body: 'second' },
      ],
      expectedLabels: ['doc#1 / v1', 'doc#1 / v2'],
      targetIndex: 1,
      expectedKeyPayload: { pk: 'doc#1', version: 'v2' },
    },
    {
      label: 'custom partition key + sk',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'sk', kind: 'S' },
      items: [
        { tenant_id: 'acme', sk: 'item#1', body: 'first' },
        { tenant_id: 'beta', sk: 'item#1', body: 'second' },
      ],
      expectedLabels: ['acme / item#1', 'beta / item#1'],
      targetIndex: 1,
      expectedKeyPayload: { tenant_id: 'beta', sk: 'item#1' },
    },
    {
      label: 'wholly custom partition and numeric sort keys',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'revision', kind: 'N' },
      items: [
        { tenant_id: 'acme', revision: 0, body: 'zero' },
        { tenant_id: 'acme', revision: 7, body: 'seven' },
      ],
      expectedLabels: ['acme / 0', 'acme / 7'],
      targetIndex: 0,
      expectedKeyPayload: { tenant_id: 'acme', revision: 0 },
    },
    {
      label: 'swapped sk/pk schema names without alias guessing',
      partition_key: { name: 'sk', kind: 'S' },
      sort_key: { name: 'pk', kind: 'S' },
      items: [
        { sk: 'part-a', pk: 'sort-1', body: 'first' },
        { sk: 'part-a', pk: 'sort-2', body: 'second' },
      ],
      expectedLabels: ['part-a / sort-1', 'part-a / sort-2'],
      targetIndex: 1,
      expectedKeyPayload: { sk: 'part-a', pk: 'sort-2' },
    },
    {
      label: 'single custom partition key ignoring decoy pk/sk attributes',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: null,
      items: [
        { tenant_id: 'acme', pk: 'decoy-pk', sk: 'decoy-sk' },
        { tenant_id: 'beta', pk: 'decoy-pk', sk: 'decoy-sk' },
      ],
      expectedLabels: ['acme', 'beta'],
      targetIndex: 1,
      expectedKeyPayload: { tenant_id: 'beta' },
    },
  ])(
    'displays all declared key parts unambiguously in rows and delete confirmation for $label',
    async ({ partition_key, sort_key, items, expectedLabels, targetIndex, expectedKeyPayload }) => {
      const user = userEvent.setup();
      const table: TableOverviewView = {
        ...SAMPLE_TABLE,
        partition_key,
        sort_key,
      };
      renderPanel(table, items);

      const rows = screen.getAllByRole('row').slice(1);
      expect(rows).toHaveLength(items.length);
      for (const [idx, expectedLabel] of expectedLabels.entries()) {
        const keyCell = within(rows[idx]).getAllByRole('cell')[0];
        expect(keyCell).toHaveTextContent(expectedLabel);
      }
      expect(new Set(expectedLabels).size).toBe(items.length);

      const targetRow = rows[targetIndex];
      await user.click(within(targetRow).getByRole('button', { name: 'Delete item' }));

      const dialog = await screen.findByRole('alertdialog');
      expect(dialog).toHaveTextContent(`Delete item ${expectedLabels[targetIndex]}?`);

      await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
      expect(api.deleteUserTableItem).toHaveBeenCalledTimes(1);
      expect(api.deleteUserTableItem).toHaveBeenCalledWith(
        table.name,
        expectedKeyPayload,
        'csrf-user',
        undefined,
      );
    },
  );

  it('preserves schema-named key payload on UpdateItem edits for mixed-naming schemas', async () => {
    const user = userEvent.setup();
    const table: TableOverviewView = {
      ...SAMPLE_TABLE,
      partition_key: { name: 'pk', kind: 'S' },
      sort_key: { name: 'version', kind: 'S' },
    };
    const items = [
      { pk: 'doc#1', version: 'v1', body: 'before' },
      { pk: 'doc#1', version: 'v2', body: 'other' },
    ];
    renderPanel(table, items);

    const rows = screen.getAllByRole('row').slice(1);
    await user.click(within(rows[0]).getByRole('button', { name: 'Edit item' }));

    const editor = await screen.findByRole('textbox', { name: 'Item JSON' });
    await user.clear(editor);
    await user.paste(JSON.stringify({ pk: 'doc#1', version: 'v1', body: 'after' }));
    await user.click(screen.getByRole('button', { name: 'Save Item' }));

    expect(api.updateUserTableItem).toHaveBeenCalledTimes(1);
    expect(api.updateUserTableItem).toHaveBeenCalledWith(
      table.name,
      { pk: 'doc#1', version: 'v1' },
      { pk: 'doc#1', version: 'v1', body: 'after' },
      'csrf-user',
      undefined,
    );
  });
});
