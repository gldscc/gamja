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
            rows: [[{ type: 'int', value: '1' }, { type: 'string', value: 'row-1' }]],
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
          rows: [[{ type: 'int', value: '2' }, { type: 'string', value: 'row-2' }]],
          truncated: false,
        });
      }
      if (url === '/console/api/user/rdb/query') {
        return jsonResponse({
          columns: [{ name: 'count', data_type: 'int8', nullable: false }],
          rows: [[{ type: 'int', value: '1000' }]],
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
    let connectMode: 'denied' | 'cookie' | 'ok' = 'denied';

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
        if (connectMode === 'cookie') {
          return jsonResponse(
            {
              error: 'sign-in method not supported for RDB',
              code: 'UnsupportedAuthMethod',
            },
            403,
          );
        }
        return jsonResponse({
          containers: [{ id: 'appdb', name: 'appdb', kind: 'database' }],
        });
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
          rows: [[{ type: 'int', value: '1' }]],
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

    // 2. Cookie session surfaces typed error and keeps SQL runner disabled without a confirmed connection.
    connectMode = 'cookie';
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await screen.findByText('sign-in method not supported for RDB');
    await user.click(screen.getByRole('button', { name: 'SQL runner' }));
    expect(screen.getByRole('button', { name: 'Run query' })).toBeDisabled();

    // Establish a confirmed connection before running SQL queries.
    connectMode = 'ok';
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await screen.findByRole('button', { name: 'appdb' });
    expect(screen.getByRole('button', { name: 'Run query' })).toBeEnabled();

    // 3. DELETE in SQL runner fails read-only.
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

  it('scopes caches and in-flight requests to the connected target and clears state on reconnect', async () => {
    const user = userEvent.setup();
    let resolveDelayedSql: ((res: Response) => void) | null = null;
    let resolveDelayedCollections: ((res: Response) => void) | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      const isClusterA = String(body.resource_arn).includes(':cluster:alpha');

      if (url === '/console/api/user/rdb/containers') {
        const name = isClusterA ? 'alpha' : 'beta';
        return jsonResponse({
          containers: [
            { id: `cluster:${name}`, name, kind: 'cluster' },
            { id: 'appdb', name: 'appdb', kind: 'database', parent_id: `cluster:${name}` },
            { id: 'auxdb', name: 'auxdb', kind: 'database', parent_id: `cluster:${name}` },
          ],
        });
      }
      if (url === '/console/api/user/rdb/collections') {
        if (isClusterA && body.database === 'auxdb') {
          return new Promise<Response>((resolve) => {
            resolveDelayedCollections = resolve;
          });
        }
        if (isClusterA && body.database === 'appdb') {
          return jsonResponse({
            collections: [
              {
                id: 'public.alpha_table',
                container_id: 'appdb',
                namespace: 'public',
                name: 'alpha_table',
                kind: 'BASE TABLE',
              },
            ],
          });
        }
        return jsonResponse({
          collections: [
            {
              id: 'public.beta_table',
              container_id: body.database,
              namespace: 'public',
              name: 'beta_table',
              kind: 'BASE TABLE',
            },
          ],
        });
      }
      if (url === '/console/api/user/rdb/describe') {
        return jsonResponse({
          collection: {
            id: `public.${body.table}`,
            container_id: 'appdb',
            namespace: 'public',
            name: body.table,
            kind: 'BASE TABLE',
          },
          fields: [{ name: 'id', data_type: 'bigint', nullable: false, is_key: true, ordinal: 1 }],
          key_fields: ['id'],
          paging_supported: true,
        });
      }
      if (url === '/console/api/user/rdb/page') {
        return jsonResponse({
          schema: {
            collection: {
              id: `public.${body.table}`,
              container_id: 'appdb',
              namespace: 'public',
              name: body.table,
              kind: 'BASE TABLE',
            },
            fields: [{ name: 'id', data_type: 'bigint', nullable: false, is_key: true, ordinal: 1 }],
            key_fields: ['id'],
            paging_supported: true,
          },
          rows: [[{ type: 'string', value: isClusterA ? 'alpha-row' : 'beta-row' }]],
          truncated: false,
        });
      }
      if (url === '/console/api/user/rdb/query') {
        return new Promise<Response>((resolve) => {
          resolveDelayedSql = resolve;
        });
      }
      return jsonResponse({}, 404);
    });

    render(<UserRdbView csrfToken="csrf-1" locale="en" />);
    const resInput = screen.getByLabelText('Cluster Resource ARN');
    const secInput = screen.getByLabelText('Secret ARN');

    // Connect to cluster alpha and load appdb -> alpha_table.
    await user.clear(resInput);
    await user.type(resInput, 'arn:gamja:rdb:us-east-1:root:cluster:alpha');
    await user.type(secInput, 'arn:aws:secretsmanager:us-east-1:000000000000:secret:alpha');
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await user.click(await screen.findByRole('button', { name: 'appdb' }));
    await user.click(await screen.findByRole('button', { name: 'alpha_table' }));
    await screen.findByText('alpha-row');

    // Start in-flight collections and SQL requests on alpha that settle AFTER reconnecting to beta.
    await user.click(screen.getByRole('button', { name: 'auxdb' }));
    expect(resolveDelayedCollections).not.toBeNull();
    await user.click(screen.getByRole('button', { name: 'SQL runner' }));
    await user.click(screen.getByRole('button', { name: 'Run query' }));
    expect(resolveDelayedSql).not.toBeNull();

    // Switch to cluster beta (which also has databases named 'appdb' and 'auxdb').
    await user.clear(resInput);
    await user.type(resInput, 'arn:gamja:rdb:us-east-1:root:cluster:beta');
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await screen.findByText('beta');

    // Previous alpha grid/tree state must be cleared; expanding beta's 'appdb' must load beta_table.
    expect(screen.queryByText('alpha_table')).not.toBeInTheDocument();
    expect(screen.queryByText('alpha-row')).not.toBeInTheDocument();

    // Resolve the stale collections and SQL responses from alpha and verify beta stays unchanged.
    resolveDelayedCollections!(
      jsonResponse({
        collections: [
          {
            id: 'public.stale_alpha_aux',
            container_id: 'auxdb',
            namespace: 'public',
            name: 'stale_alpha_aux',
            kind: 'BASE TABLE',
          },
        ],
      }),
    );
    resolveDelayedSql!(
      jsonResponse({
        columns: [{ name: 'tag', data_type: 'text', nullable: false }],
        rows: [[{ type: 'string', value: 'stale-alpha-sql' }]],
        row_count: 1,
        truncated: false,
      }),
    );
    await user.click(screen.getByRole('button', { name: 'appdb' }));
    await screen.findByRole('button', { name: 'beta_table' });
    expect(screen.queryByText('alpha_table')).not.toBeInTheDocument();
    expect(screen.queryByText('stale_alpha_aux')).not.toBeInTheDocument();
    expect(screen.queryByText('stale-alpha-sql')).not.toBeInTheDocument();
  });

  it('renders adjacent BIGINT values above Number.MAX_SAFE_INTEGER distinctly without precision loss', async () => {
    const user = userEvent.setup();
    const idA = '9007199254740992'; // Number.MAX_SAFE_INTEGER + 1
    const idB = '9007199254740993'; // Number.MAX_SAFE_INTEGER + 2 (collides in JS Number)
    const idMax = '9223372036854775807'; // i64::MAX

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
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
              id: 'public.bigints',
              container_id: 'appdb',
              namespace: 'public',
              name: 'bigints',
              kind: 'BASE TABLE',
            },
          ],
        });
      }
      if (url === '/console/api/user/rdb/describe') {
        return jsonResponse({
          collection: {
            id: 'public.bigints',
            container_id: 'appdb',
            namespace: 'public',
            name: 'bigints',
            kind: 'BASE TABLE',
          },
          fields: [{ name: 'id', data_type: 'bigint', nullable: false, is_key: true, ordinal: 1 }],
          key_fields: ['id'],
          paging_supported: true,
        });
      }
      if (url === '/console/api/user/rdb/page') {
        return jsonResponse({
          schema: {
            collection: {
              id: 'public.bigints',
              container_id: 'appdb',
              namespace: 'public',
              name: 'bigints',
              kind: 'BASE TABLE',
            },
            fields: [{ name: 'id', data_type: 'bigint', nullable: false, is_key: true, ordinal: 1 }],
            key_fields: ['id'],
            paging_supported: true,
          },
          rows: [
            [{ type: 'int', value: idA }],
            [{ type: 'int', value: idB }],
            [{ type: 'int', value: idMax }],
          ],
          truncated: false,
        });
      }
      if (url === '/console/api/user/rdb/query') {
        return jsonResponse({
          columns: [{ name: 'id', data_type: 'int8', nullable: false }],
          rows: [[{ type: 'int', value: idA }], [{ type: 'int', value: idB }]],
          row_count: 2,
          truncated: false,
        });
      }
      return jsonResponse({}, 404);
    });

    render(<UserRdbView csrfToken="csrf-1" locale="en" />);
    await user.type(
      screen.getByLabelText('Secret ARN'),
      'arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db',
    );
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await user.click(await screen.findByRole('button', { name: 'appdb' }));
    await user.click(await screen.findByRole('button', { name: 'bigints' }));

    await screen.findByText(idA);
    expect(screen.getByText(idB)).toBeInTheDocument();
    expect(screen.getByText(idMax)).toBeInTheDocument();

    // Also verify distinct rendering in the SQL runner.
    await user.click(screen.getByRole('button', { name: 'SQL runner' }));
    await user.click(screen.getByRole('button', { name: 'Run query' }));
    await screen.findByText(idA);
    expect(screen.getByText(idB)).toBeInTheDocument();
  });

  it('blocks SQL submission during pending reconnect, ignores draft ARN edits, and keys results to confirmed connection', async () => {
    const user = userEvent.setup();
    let resolveBetaConnect: ((res: Response) => void) | null = null;
    let resolveAlphaSql: ((res: Response) => void) | null = null;
    const queryTargets: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      const arn = String(body.resource_arn ?? '');

      if (url === '/console/api/user/rdb/containers') {
        if (arn.includes(':cluster:alpha')) {
          return jsonResponse({
            containers: [
              { id: 'cluster:alpha', name: 'alpha', kind: 'cluster' },
              { id: 'appdb', name: 'appdb', kind: 'database', parent_id: 'cluster:alpha' },
            ],
          });
        }
        if (arn.includes(':cluster:beta')) {
          return new Promise<Response>((resolve) => {
            resolveBetaConnect = resolve;
          });
        }
        return jsonResponse({ error: `unexpected connect target ${arn}` }, 400);
      }

      if (url === '/console/api/user/rdb/query') {
        queryTargets.push(arn);
        if (arn.includes(':cluster:alpha')) {
          return new Promise<Response>((resolve) => {
            resolveAlphaSql = resolve;
          });
        }
        return jsonResponse({
          columns: [{ name: 'cluster', data_type: 'text', nullable: false }],
          rows: [[{ type: 'string', value: `sql-from-${arn.split(':cluster:')[1]}` }]],
          row_count: 1,
          truncated: false,
        });
      }

      return jsonResponse({}, 404);
    });

    render(<UserRdbView csrfToken="csrf-1" locale="en" />);
    const resInput = screen.getByLabelText('Cluster Resource ARN');
    const secInput = screen.getByLabelText('Secret ARN');

    // Before any confirmed connection, SQL runner refuses submissions even when draft fields are populated.
    await user.clear(resInput);
    await user.type(resInput, 'arn:gamja:rdb:us-east-1:root:cluster:alpha');
    await user.type(secInput, 'arn:aws:secretsmanager:us-east-1:000000000000:secret:alpha');
    await user.click(screen.getByRole('button', { name: 'SQL runner' }));
    expect(screen.getByRole('button', { name: 'Run query' })).toBeDisabled();
    expect(queryTargets).toEqual([]);

    // Confirm connection to alpha and start a deferred SQL query on alpha.
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    await screen.findByText('alpha');
    const runButton = screen.getByRole('button', { name: 'Run query' });
    expect(runButton).toBeEnabled();
    await user.click(runButton);
    expect(resolveAlphaSql).not.toBeNull();
    expect(queryTargets).toEqual(['arn:gamja:rdb:us-east-1:root:cluster:alpha']);

    // Begin reconnect to beta (stays pending with deferred response).
    await user.clear(resInput);
    await user.type(resInput, 'arn:gamja:rdb:us-east-1:root:cluster:beta');
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    expect(resolveBetaConnect).not.toBeNull();

    // While Connect to beta is pending, edit draft ARN to gamma and attempt to submit SQL.
    await user.clear(resInput);
    await user.type(resInput, 'arn:gamja:rdb:us-east-1:root:cluster:gamma');
    expect(screen.getByRole('button', { name: 'Run query' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Run query' }));
    expect(queryTargets).toEqual(['arn:gamja:rdb:us-east-1:root:cluster:alpha']);

    // Settle the deferred SQL response from alpha while beta reconnect is pending.
    resolveAlphaSql!(
      jsonResponse({
        columns: [{ name: 'cluster', data_type: 'text', nullable: false }],
        rows: [[{ type: 'string', value: 'stale-alpha-result' }]],
        row_count: 1,
        truncated: false,
      }),
    );

    // Now confirm beta connection; stale alpha result must not appear and draft gamma must not be queried.
    resolveBetaConnect!(
      jsonResponse({
        containers: [
          { id: 'cluster:beta', name: 'beta', kind: 'cluster' },
          { id: 'betadb', name: 'betadb', kind: 'database', parent_id: 'cluster:beta' },
        ],
      }),
    );
    await screen.findByText('beta');
    expect(screen.queryByText('stale-alpha-result')).not.toBeInTheDocument();

    // Submitting SQL now must target the confirmed beta connection, NOT the draft gamma input field.
    const confirmedRun = screen.getByRole('button', { name: 'Run query' });
    expect(confirmedRun).toBeEnabled();
    await user.click(confirmedRun);
    await screen.findByText('sql-from-beta');
    expect(queryTargets).toEqual([
      'arn:gamja:rdb:us-east-1:root:cluster:alpha',
      'arn:gamja:rdb:us-east-1:root:cluster:beta',
    ]);
    expect(screen.queryByText('sql-from-gamma')).not.toBeInTheDocument();
  });
});
