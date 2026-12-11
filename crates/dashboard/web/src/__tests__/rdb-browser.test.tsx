import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { UserRdbView } from '@/views/user/UserRdbView';

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

describe('UserRdbView (Phase D5 Console RDB browser)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('browses cluster tree, opens PK table, pages rows, and runs SELECT count(*)', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const body = init?.body ? JSON.parse(String(init.body)) : {};

      if (url === '/console/api/user/rdb/containers') {
        return jsonResponse({
          containers: [
            { id: 'cluster:orders', name: 'orders', kind: 'cluster' },
            { id: 'appdb', name: 'appdb', kind: 'database', parent_id: 'cluster:orders' },
          ],
        });
      }
      if (url === '/console/api/user/rdb/collections') {
        return jsonResponse({
          collections: [
            {
              id: 'public.items',
              container_id: 'appdb',
              namespace: 'public',
              name: 'items',
              kind: 'BASE TABLE',
            },
          ],
        });
      }
      if (url === '/console/api/user/rdb/describe') {
        return jsonResponse({
          collection: {
            id: 'public.items',
            container_id: 'appdb',
            namespace: 'public',
            name: 'items',
            kind: 'BASE TABLE',
          },
          fields: [
            { name: 'id', data_type: 'bigint', nullable: false, is_key: true, ordinal: 1 },
            { name: 'name', data_type: 'text', nullable: false, is_key: false, ordinal: 2 },
          ],
          key_fields: ['id'],
          paging_supported: true,
        });
      }
      if (url === '/console/api/user/rdb/page') {
        if (!body.cursor) {
          return jsonResponse({
            schema: {
              collection: {
                id: 'public.items',
                container_id: 'appdb',
                namespace: 'public',
                name: 'items',
                kind: 'BASE TABLE',
              },
              fields: [
                { name: 'id', data_type: 'bigint', nullable: false, is_key: true, ordinal: 1 },
                { name: 'name', data_type: 'text', nullable: false, is_key: false, ordinal: 2 },
              ],
              key_fields: ['id'],
              paging_supported: true,
            },
            rows: [[{ type: 'int', value: 1 }, { type: 'string', value: 'row-1' }]],
            next_cursor: 'cursor-page-2',
            truncated: false,
          });
        }
        return jsonResponse({
          schema: {
            collection: {
              id: 'public.items',
              container_id: 'appdb',
              namespace: 'public',
              name: 'items',
              kind: 'BASE TABLE',
            },
            fields: [
              { name: 'id', data_type: 'bigint', nullable: false, is_key: true, ordinal: 1 },
              { name: 'name', data_type: 'text', nullable: false, is_key: false, ordinal: 2 },
            ],
            key_fields: ['id'],
            paging_supported: true,
          },
          rows: [[{ type: 'int', value: 2 }, { type: 'string', value: 'row-2' }]],
          truncated: false,
        });
      }
      if (url === '/console/api/user/rdb/query') {
        return jsonResponse({
          columns: [{ name: 'count', data_type: 'int8', nullable: false }],
          rows: [[{ type: 'int', value: 1000 }]],
          row_count: 1,
          truncated: false,
        });
      }
      return jsonResponse({ error: `unexpected ${url}` }, 404);
    });

    render(<UserRdbView csrfToken="csrf-1" locale="en" />);

    await user.type(
      screen.getByLabelText('Secret ARN'),
      'arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db',
    );
    await user.click(screen.getByRole('button', { name: 'Connect' }));

    await screen.findByText('orders');
    await user.click(screen.getByRole('button', { name: 'appdb' }));
    await user.click(await screen.findByRole('button', { name: 'items' }));

    await screen.findByText('row-1');
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    await screen.findByText('row-2');

    // Switch to SQL runner and run SELECT count(*).
    await user.click(screen.getByRole('button', { name: 'SQL runner' }));
    await user.click(screen.getByRole('button', { name: 'Run query' }));
    await screen.findByText('1000');

    expect(fetchMock).toHaveBeenCalled();
  });

  it('shows columns and SQL-runner notice with no paging for a table without a primary key', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url === '/console/api/user/rdb/containers') {
        return jsonResponse({
          containers: [{ id: 'appdb', name: 'appdb', kind: 'database' }],
        });
      }
      if (url === '/console/api/user/rdb/collections') {
        return jsonResponse({
          collections: [
            {
              id: 'public.no_pk_logs',
              container_id: 'appdb',
              namespace: 'public',
              name: 'no_pk_logs',
              kind: 'BASE TABLE',
            },
          ],
        });
      }
      if (url === '/console/api/user/rdb/describe') {
        return jsonResponse({
          collection: {
            id: 'public.no_pk_logs',
            container_id: 'appdb',
            namespace: 'public',
            name: 'no_pk_logs',
            kind: 'BASE TABLE',
          },
          fields: [
            { name: 'ts', data_type: 'bigint', nullable: false, is_key: false, ordinal: 1 },
            { name: 'msg', data_type: 'text', nullable: true, is_key: false, ordinal: 2 },
          ],
          key_fields: [],
          paging_supported: false,
          notice: 'no primary key: use the SQL runner',
        });
      }
      return jsonResponse({ error: `unexpected ${url}` }, 404);
    });

    render(<UserRdbView csrfToken="csrf-1" locale="en" />);
    await user.type(
      screen.getByLabelText('Secret ARN'),
      'arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db',
    );
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await user.click(await screen.findByRole('button', { name: 'appdb' }));
    await user.click(await screen.findByRole('button', { name: 'no_pk_logs' }));

    await screen.findByText('no primary key: use the SQL runner');
    expect(screen.getByText('ts')).toBeInTheDocument();
    expect(screen.getByText('msg')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Next page' })).not.toBeInTheDocument();

    // Ensure /page was never called for the no-PK table.
    const calledUrls = fetchMock.mock.calls.map(([url]) => String(url));
    expect(calledUrls).not.toContain('/console/api/user/rdb/page');
  });

  it('surfaces read-only DELETE error, access denied with Request ID, cookie error, and truncation notice', async () => {
    const user = userEvent.setup();
    let queryMode: 'delete' | 'truncated' = 'delete';
    let connectMode: 'denied' | 'cookie' = 'denied';

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url === '/console/api/user/rdb/containers') {
        if (connectMode === 'denied') {
          return jsonResponse(
            {
              error: 'User is not authorized to perform: rds-data:ExecuteStatement',
              code: 'AccessDenied',
              request_id: 'req-denied-42',
            },
            403,
            { 'x-amzn-requestid': 'req-denied-42' },
          );
        }
        return jsonResponse(
          {
            error: 'sign-in method not supported for RDB',
            code: 'UnsupportedAuthMethod',
          },
          403,
        );
      }
      if (url === '/console/api/user/rdb/query') {
        if (queryMode === 'delete') {
          return jsonResponse(
            {
              error: 'cannot execute DELETE in a read-only transaction',
              code: 'ReadOnlyTransaction',
              request_id: 'req-ro-7',
            },
            400,
          );
        }
        return jsonResponse({
          columns: [{ name: 'n', data_type: 'int8', nullable: false }],
          rows: [[{ type: 'int', value: 1 }]],
          row_count: 1000,
          truncated: true,
          truncation_notice: 'Results truncated at 1000 rows or 1 MiB limit; refine your query.',
        });
      }
      return jsonResponse({}, 404);
    });

    render(<UserRdbView csrfToken="csrf-1" locale="en" />);
    await user.type(
      screen.getByLabelText('Secret ARN'),
      'arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db',
    );

    // 1. Access denied surfaces Request ID.
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await screen.findByText('Request ID: req-denied-42');
    expect(screen.getByText(/rds-data:ExecuteStatement/)).toBeInTheDocument();

    // 2. Cookie session surfaces typed error.
    connectMode = 'cookie';
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await screen.findByText('sign-in method not supported for RDB');

    // 3. DELETE in SQL runner fails read-only.
    await user.click(screen.getByRole('button', { name: 'SQL runner' }));
    const editor = screen.getByLabelText('SQL query');
    await user.clear(editor);
    await user.type(editor, 'DELETE FROM public.items');
    await user.click(screen.getByRole('button', { name: 'Run query' }));
    await screen.findByText(/cannot execute DELETE in a read-only transaction/);

    // 4. Truncated result shows truncation notice.
    queryMode = 'truncated';
    await user.click(screen.getByRole('button', { name: 'Run query' }));
    await waitFor(() => {
      expect(screen.getByText(/Results truncated at 1000 rows or 1 MiB limit/)).toBeInTheDocument();
    });
  });
});
