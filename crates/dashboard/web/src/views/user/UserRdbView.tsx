import { Database, RefreshCw, Terminal } from 'lucide-react';
import * as React from 'react';
import { RdbErrorBanner } from '@/components/user/rdb/RdbErrorBanner';
import { RdbGridPanel } from '@/components/user/rdb/RdbGridPanel';
import { RdbSqlRunnerPanel } from '@/components/user/rdb/RdbSqlRunnerPanel';
import { RdbTreePanel } from '@/components/user/rdb/RdbTreePanel';
import { Button } from '@/components/ui/button';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  describeRdbTable,
  listRdbCollections,
  listRdbContainers,
  pageRdbTable,
  RDB_MAX_PAGE_LIMIT,
  runRdbSqlQuery,
} from '@/lib/api/rdb';
import type { Locale } from '@/lib/types';
import type {
  DataSourceCollection,
  DataSourceCollectionSchema,
  DataSourceContainer,
  DataSourcePageResult,
  RdbSqlRunnerResult,
} from '@/lib/types/rdb';

export interface UserRdbViewProps {
  csrfToken: string;
  locale: Locale;
}

type RdbTab = 'grid' | 'sql';

export function UserRdbView({ csrfToken }: UserRdbViewProps) {
  const [resourceArn, setResourceArn] = React.useState(
    'arn:gamja:rdb:us-east-1:root:cluster:default',
  );
  const [secretArn, setSecretArn] = React.useState('');
  const [activeTab, setActiveTab] = React.useState<RdbTab>('grid');

  const [containers, setContainers] = React.useState<DataSourceContainer[]>([]);
  const [treeLoading, setTreeLoading] = React.useState(false);
  const [treeError, setTreeError] = React.useState<Error | null>(null);

  const [expandedDatabases, setExpandedDatabases] = React.useState<Record<string, boolean>>({});
  const [collectionsByDb, setCollectionsByDb] = React.useState<
    Record<string, DataSourceCollection[]>
  >({});
  const [loadingDb, setLoadingDb] = React.useState<string | null>(null);

  const [selectedDb, setSelectedDb] = React.useState('postgres');
  const [selectedCollection, setSelectedCollection] = React.useState<DataSourceCollection | null>(
    null,
  );
  const [schema, setSchema] = React.useState<DataSourceCollectionSchema | null>(null);
  const [page, setPage] = React.useState<DataSourcePageResult | null>(null);
  const [pageNumber, setPageNumber] = React.useState(1);
  const [pageLimit, setPageLimit] = React.useState(50);
  const [gridLoading, setGridLoading] = React.useState(false);
  const [gridError, setGridError] = React.useState<Error | null>(null);

  const [sql, setSql] = React.useState('SELECT count(*) FROM public.items;');
  const [sqlRunning, setSqlRunning] = React.useState(false);
  const [sqlResult, setSqlResult] = React.useState<RdbSqlRunnerResult | null>(null);
  const [sqlError, setSqlError] = React.useState<Error | null>(null);

  const treeReq = useLatestRequest();
  const gridReq = useLatestRequest();
  const sqlReq = useLatestRequest();

  const loadContainers = React.useCallback(async () => {
    const resArn = resourceArn.trim();
    const secArn = secretArn.trim();
    if (!resArn || !secArn) return;
    const token = treeReq.begin();
    setTreeLoading(true);
    setTreeError(null);
    try {
      const list = await listRdbContainers(
        { resource_arn: resArn, secret_arn: secArn },
        csrfToken,
      );
      if (!treeReq.isCurrent(token)) return;
      setContainers(list);
      const firstDb = list.find((c) => c.kind === 'database');
      if (firstDb) {
        setSelectedDb(firstDb.id);
      }
    } catch (err) {
      if (!treeReq.isCurrent(token)) return;
      setTreeError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      if (treeReq.isCurrent(token)) {
        setTreeLoading(false);
      }
    }
  }, [csrfToken, resourceArn, secretArn, treeReq]);

  const handleToggleDatabase = React.useCallback(
    async (database: string) => {
      const nextOpen = !expandedDatabases[database];
      setExpandedDatabases((prev) => ({ ...prev, [database]: nextOpen }));
      setSelectedDb(database);
      if (!nextOpen || collectionsByDb[database]) return;
      setLoadingDb(database);
      setTreeError(null);
      try {
        const list = await listRdbCollections(
          {
            resource_arn: resourceArn.trim(),
            secret_arn: secretArn.trim(),
            database,
          },
          csrfToken,
        );
        setCollectionsByDb((prev) => ({ ...prev, [database]: list }));
      } catch (err) {
        setTreeError(err instanceof Error ? err : new Error(String(err)));
      } finally {
        setLoadingDb((cur) => (cur === database ? null : cur));
      }
    },
    [collectionsByDb, csrfToken, expandedDatabases, resourceArn, secretArn],
  );

  const loadTable = React.useCallback(
    async (collection: DataSourceCollection, cursor: string | null, limit: number, nextPageNum: number) => {
      const boundedLimit = Math.min(Math.max(1, limit), RDB_MAX_PAGE_LIMIT);
      const token = gridReq.begin();
      setGridLoading(true);
      setGridError(null);
      try {
        const described = await describeRdbTable(
          {
            resource_arn: resourceArn.trim(),
            secret_arn: secretArn.trim(),
            database: collection.container_id,
            schema: collection.namespace,
            table: collection.name,
          },
          csrfToken,
        );
        if (!gridReq.isCurrent(token)) return;
        setSchema(described);
        if (!described.paging_supported) {
          setPage(null);
          setPageNumber(1);
          return;
        }
        const paged = await pageRdbTable(
          {
            resource_arn: resourceArn.trim(),
            secret_arn: secretArn.trim(),
            database: collection.container_id,
            schema: collection.namespace,
            table: collection.name,
            cursor,
            limit: boundedLimit,
          },
          csrfToken,
        );
        if (!gridReq.isCurrent(token)) return;
        setPage(paged);
        setPageNumber(nextPageNum);
      } catch (err) {
        if (!gridReq.isCurrent(token)) return;
        setGridError(err instanceof Error ? err : new Error(String(err)));
      } finally {
        if (gridReq.isCurrent(token)) {
          setGridLoading(false);
        }
      }
    },
    [csrfToken, gridReq, resourceArn, secretArn],
  );

  const handleSelectCollection = React.useCallback(
    (collection: DataSourceCollection) => {
      setSelectedCollection(collection);
      setSelectedDb(collection.container_id);
      setActiveTab('grid');
      void loadTable(collection, null, pageLimit, 1);
    },
    [loadTable, pageLimit],
  );

  const handleRunSql = React.useCallback(async () => {
    const resArn = resourceArn.trim();
    const secArn = secretArn.trim();
    if (!resArn || !secArn || !sql.trim()) return;
    const token = sqlReq.begin();
    setSqlRunning(true);
    setSqlError(null);
    try {
      const res = await runRdbSqlQuery(
        {
          resource_arn: resArn,
          secret_arn: secArn,
          database: selectedDb,
          sql,
        },
        csrfToken,
      );
      if (!sqlReq.isCurrent(token)) return;
      setSqlResult(res);
    } catch (err) {
      if (!sqlReq.isCurrent(token)) return;
      setSqlResult(null);
      setSqlError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      if (sqlReq.isCurrent(token)) {
        setSqlRunning(false);
      }
    }
  }, [csrfToken, resourceArn, secretArn, selectedDb, sql, sqlReq]);

  return (
    <div className="space-y-4">
      {/* Connection target bar */}
      <div className="rounded-lg border border-line bg-surface p-4">
        <div className="grid gap-3 md:grid-cols-[1fr_1fr_auto] md:items-end">
          <label className="block space-y-1">
            <span className="text-xs font-medium text-ink-2">Cluster Resource ARN</span>
            <input
              aria-label="Cluster Resource ARN"
              type="text"
              value={resourceArn}
              onChange={(e) => setResourceArn(e.target.value)}
              placeholder="arn:gamja:rdb:us-east-1:root:cluster:default"
              className="w-full rounded border border-line bg-canvas px-2.5 py-1.5 font-code text-xs text-ink"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-xs font-medium text-ink-2">Secret ARN</span>
            <input
              aria-label="Secret ARN"
              type="text"
              value={secretArn}
              onChange={(e) => setSecretArn(e.target.value)}
              placeholder="arn:aws:secretsmanager:us-east-1:000000000000:secret:my-db-secret"
              className="w-full rounded border border-line bg-canvas px-2.5 py-1.5 font-code text-xs text-ink"
            />
          </label>
          <Button
            size="sm"
            variant="primary"
            icon={RefreshCw}
            loading={treeLoading}
            disabled={treeLoading || !resourceArn.trim() || !secretArn.trim()}
            onClick={() => void loadContainers()}
          >
            Connect
          </Button>
        </div>
      </div>

      {treeError && <RdbErrorBanner error={treeError} />}

      <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
        <RdbTreePanel
          containers={containers}
          expandedDatabases={expandedDatabases}
          collectionsByDb={collectionsByDb}
          loadingDb={loadingDb}
          selectedCollection={selectedCollection}
          onToggleDatabase={(db) => void handleToggleDatabase(db)}
          onSelectCollection={handleSelectCollection}
        />

        <div className="min-w-0 space-y-3">
          <div className="flex items-center gap-2 border-b border-line pb-2">
            <Button
              size="sm"
              variant={activeTab === 'grid' ? 'primary' : 'secondary'}
              icon={Database}
              onClick={() => setActiveTab('grid')}
            >
              Table grid
            </Button>
            <Button
              size="sm"
              variant={activeTab === 'sql' ? 'primary' : 'secondary'}
              icon={Terminal}
              onClick={() => setActiveTab('sql')}
            >
              SQL runner
            </Button>
          </div>

          {activeTab === 'grid' ? (
            <RdbGridPanel
              schema={schema}
              page={page}
              pageNumber={pageNumber}
              pageLimit={pageLimit}
              loading={gridLoading}
              error={gridError}
              onChangeLimit={(nextLimit) => {
                setPageLimit(nextLimit);
                if (selectedCollection) {
                  void loadTable(selectedCollection, null, nextLimit, 1);
                }
              }}
              onFirstPage={() => {
                if (selectedCollection) {
                  void loadTable(selectedCollection, null, pageLimit, 1);
                }
              }}
              onNextPage={() => {
                if (selectedCollection && page?.next_cursor) {
                  void loadTable(selectedCollection, page.next_cursor, pageLimit, pageNumber + 1);
                }
              }}
              onOpenSqlRunner={() => setActiveTab('sql')}
            />
          ) : (
            <RdbSqlRunnerPanel
              database={selectedDb}
              sql={sql}
              running={sqlRunning}
              result={sqlResult}
              error={sqlError}
              onChangeSql={setSql}
              onRun={() => void handleRunSql()}
            />
          )}
        </div>
      </div>
    </div>
  );
}
