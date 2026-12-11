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

interface ConnectedTarget {
  resource_arn: string;
  secret_arn: string;
}

function targetCacheKey(target: ConnectedTarget | null): string {
  return target ? `${target.resource_arn}\0${target.secret_arn}` : '';
}

export function UserRdbView({ csrfToken }: UserRdbViewProps) {
  const [resourceArn, setResourceArn] = React.useState(
    'arn:gamja:rdb:us-east-1:root:cluster:default',
  );
  const [secretArn, setSecretArn] = React.useState('');
  const [connectedTarget, setConnectedTarget] = React.useState<ConnectedTarget | null>(null);
  const [activeTab, setActiveTab] = React.useState<RdbTab>('grid');

  const [containers, setContainers] = React.useState<DataSourceContainer[]>([]);
  const [treeLoading, setTreeLoading] = React.useState(false);
  const [treeError, setTreeError] = React.useState<Error | null>(null);

  const [expandedDatabases, setExpandedDatabases] = React.useState<Record<string, boolean>>({});
  const [collectionsByTargetDb, setCollectionsByTargetDb] = React.useState<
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
  const targetSessionRef = React.useRef(0);

  const activeTargetKey = targetCacheKey(connectedTarget);
  const collectionsByDb = React.useMemo(() => {
    if (!activeTargetKey) return {};
    const prefix = `${activeTargetKey}\0`;
    const scoped: Record<string, DataSourceCollection[]> = {};
    for (const [key, list] of Object.entries(collectionsByTargetDb)) {
      if (key.startsWith(prefix)) {
        scoped[key.slice(prefix.length)] = list;
      }
    }
    return scoped;
  }, [activeTargetKey, collectionsByTargetDb]);

  const loadContainers = React.useCallback(async () => {
    const resArn = resourceArn.trim();
    const secArn = secretArn.trim();
    if (!resArn || !secArn) return;

    // Invalidate all in-flight requests and clear previous target state before connecting.
    targetSessionRef.current += 1;
    const session = targetSessionRef.current;
    const token = treeReq.begin();
    gridReq.invalidate();
    sqlReq.invalidate();

    setConnectedTarget(null);
    setContainers([]);
    setExpandedDatabases({});
    setCollectionsByTargetDb({});
    setLoadingDb(null);
    setSelectedDb('postgres');
    setSelectedCollection(null);
    setSchema(null);
    setPage(null);
    setPageNumber(1);
    setGridLoading(false);
    setGridError(null);
    setSqlRunning(false);
    setSqlResult(null);
    setSqlError(null);
    setTreeLoading(true);
    setTreeError(null);

    try {
      const list = await listRdbContainers(
        { resource_arn: resArn, secret_arn: secArn },
        csrfToken,
      );
      if (!treeReq.isCurrent(token) || targetSessionRef.current !== session) return;
      setConnectedTarget({ resource_arn: resArn, secret_arn: secArn });
      setContainers(list);
      const firstDb = list.find((c) => c.kind === 'database');
      setSelectedDb(firstDb ? firstDb.id : 'postgres');
    } catch (err) {
      if (!treeReq.isCurrent(token) || targetSessionRef.current !== session) return;
      setTreeError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      if (treeReq.isCurrent(token) && targetSessionRef.current === session) {
        setTreeLoading(false);
      }
    }
  }, [csrfToken, gridReq, resourceArn, secretArn, sqlReq, treeReq]);

  const handleToggleDatabase = React.useCallback(
    async (database: string) => {
      if (!connectedTarget) return;
      const target = connectedTarget;
      const cacheKey = `${targetCacheKey(target)}\0${database}`;
      const nextOpen = !expandedDatabases[database];
      setExpandedDatabases((prev) => ({ ...prev, [database]: nextOpen }));
      setSelectedDb(database);
      if (!nextOpen || collectionsByTargetDb[cacheKey]) return;

      const session = targetSessionRef.current;
      setLoadingDb(database);
      setTreeError(null);
      try {
        const list = await listRdbCollections(
          {
            resource_arn: target.resource_arn,
            secret_arn: target.secret_arn,
            database,
          },
          csrfToken,
        );
        if (targetSessionRef.current !== session) return;
        setCollectionsByTargetDb((prev) => ({ ...prev, [cacheKey]: list }));
      } catch (err) {
        if (targetSessionRef.current !== session) return;
        setTreeError(err instanceof Error ? err : new Error(String(err)));
      } finally {
        if (targetSessionRef.current === session) {
          setLoadingDb((cur) => (cur === database ? null : cur));
        }
      }
    },
    [collectionsByTargetDb, connectedTarget, csrfToken, expandedDatabases],
  );

  const loadTable = React.useCallback(
    async (collection: DataSourceCollection, cursor: string | null, limit: number, nextPageNum: number) => {
      if (!connectedTarget) return;
      const target = connectedTarget;
      const session = targetSessionRef.current;
      const boundedLimit = Math.min(Math.max(1, limit), RDB_MAX_PAGE_LIMIT);
      const token = gridReq.begin();
      setGridLoading(true);
      setGridError(null);
      try {
        const described = await describeRdbTable(
          {
            resource_arn: target.resource_arn,
            secret_arn: target.secret_arn,
            database: collection.container_id,
            schema: collection.namespace,
            table: collection.name,
          },
          csrfToken,
        );
        if (!gridReq.isCurrent(token) || targetSessionRef.current !== session) return;
        setSchema(described);
        if (!described.paging_supported) {
          setPage(null);
          setPageNumber(1);
          return;
        }
        const paged = await pageRdbTable(
          {
            resource_arn: target.resource_arn,
            secret_arn: target.secret_arn,
            database: collection.container_id,
            schema: collection.namespace,
            table: collection.name,
            cursor,
            limit: boundedLimit,
          },
          csrfToken,
        );
        if (!gridReq.isCurrent(token) || targetSessionRef.current !== session) return;
        setPage(paged);
        setPageNumber(nextPageNum);
      } catch (err) {
        if (!gridReq.isCurrent(token) || targetSessionRef.current !== session) return;
        setGridError(err instanceof Error ? err : new Error(String(err)));
      } finally {
        if (gridReq.isCurrent(token) && targetSessionRef.current === session) {
          setGridLoading(false);
        }
      }
    },
    [connectedTarget, csrfToken, gridReq],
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
    const target = connectedTarget ?? {
      resource_arn: resourceArn.trim(),
      secret_arn: secretArn.trim(),
    };
    if (!target.resource_arn || !target.secret_arn || !sql.trim()) return;
    const session = targetSessionRef.current;
    const token = sqlReq.begin();
    setSqlRunning(true);
    setSqlError(null);
    try {
      const res = await runRdbSqlQuery(
        {
          resource_arn: target.resource_arn,
          secret_arn: target.secret_arn,
          database: selectedDb,
          sql,
        },
        csrfToken,
      );
      if (!sqlReq.isCurrent(token) || targetSessionRef.current !== session) return;
      setSqlResult(res);
    } catch (err) {
      if (!sqlReq.isCurrent(token) || targetSessionRef.current !== session) return;
      setSqlResult(null);
      setSqlError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      if (sqlReq.isCurrent(token) && targetSessionRef.current === session) {
        setSqlRunning(false);
      }
    }
  }, [connectedTarget, csrfToken, resourceArn, secretArn, selectedDb, sql, sqlReq]);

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
