import * as React from 'react';
import { ArrowLeft, RefreshCw } from 'lucide-react';
import { BranchTimeTravelBar } from '@/components/shared/BranchTimeTravelBar';
import { useToast } from '@/components/shared/notifications';
import { CreateTableSheet } from '@/components/user/tables/CreateTableSheet';
import { TableItemsPanel } from '@/components/user/tables/TableItemsPanel';
import { TableListCard } from '@/components/user/tables/TableListCard';
import { VectorHybridWorkbench } from '@/components/user/tables/VectorHybridWorkbench';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useBranchRequestScope } from '@/hooks/useBranchRequestScope';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { loadUserTablesCatalog } from '@/hooks/useUserInventory';
import {
  ApiError,
  getUserEndpoints,
  queryUserTableItems,
  settle,
  toError,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type { Locale, TableItemRecord, TableOverviewView } from '@/lib/types';

export interface UserTablesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedTableName: string | null;
  onSelectTableName: (name: string | null) => void;
  onTablesLoaded?: (tables: TableOverviewView[]) => void;
}

export function UserTablesView({
  csrfToken,
  locale,
  selectedTableName,
  onSelectTableName,
  onTablesLoaded,
}: UserTablesViewProps) {
  const { toast } = useToast();

  const [tables, setTables] = React.useState<TableOverviewView[]>([]);
  const [canCreateTable, setCanCreateTable] = React.useState(false);
  const [tableEndpoint, setTableEndpoint] = React.useState<string>('');
  const [loading, setLoading] = React.useState(true);
  const [tablesError, setTablesError] = React.useState<Error | null>(null);
  const [tablesUpdatedAt, setTablesUpdatedAt] = React.useState<number | null>(null);
  const [createOpen, setCreateOpen] = React.useState(false);

  const [activeTab, setActiveTab] = React.useState<'items' | 'vector'>('items');
  const [selectedBranch, setSelectedBranch] = React.useState('main');
  const [asOfInput, setAsOfInput] = React.useState('');
  const [selectionTarget, setSelectionTarget] = React.useState(selectedTableName);
  if (selectionTarget !== selectedTableName) {
    setSelectionTarget(selectedTableName);
    setSelectedBranch('main');
    setAsOfInput('');
  }
  const [itemMode, setItemMode] = React.useState<'scan' | 'query' | 'get'>('scan');
  const [queryPk, setQueryPk] = React.useState('');
  const [querySk, setQuerySk] = React.useState('');
  const [items, setItems] = React.useState<TableItemRecord[]>([]);
  const [itemsLoading, setItemsLoading] = React.useState(false);
  const [itemPage, setItemPage] = React.useState(1);

  const tablesReq = useLatestRequest();
  const itemsReq = useLatestRequest();

  const loadTables = React.useCallback(async () => {
    setLoading(true);
    await tablesReq.run(
      () => Promise.all([loadUserTablesCatalog(), settle(getUserEndpoints())]),
      ([catalog, epRes]) => {
        setTables(catalog.tables);
        setCanCreateTable(catalog.canCreate);
        if (!catalog.canCreate) {
          setCreateOpen(false);
        }
        setTablesError(null);
        setTablesUpdatedAt(Date.now());
        onTablesLoaded?.(catalog.tables);
        // The endpoint is advisory display text: on failure keep the last known value.
        if (epRes.ok) {
          setTableEndpoint(epRes.value.table?.trim() || epRes.value.dynamodb?.trim() || '');
        }
      },
      (err) => {
        setTablesError(toError(err));
      },
      () => setLoading(false),
    );
  }, [onTablesLoaded, tablesReq]);

  React.useEffect(() => {
    void loadTables();
  }, [loadTables]);

  const activeTable = React.useMemo(
    () => tables.find((tbl) => tbl.name === selectedTableName) ?? null,
    [tables, selectedTableName],
  );

  const activeTableName = activeTable?.name ?? null;
  const scope = useBranchRequestScope(activeTableName, selectedBranch, asOfInput);
  const branchRequestOptions = scope.options;

  React.useLayoutEffect(() => {
    itemsReq.invalidate();
    setItems([]);
    setItemPage(1);
    setItemsLoading(false);
  }, [scope, itemsReq]);

  const loadItems = React.useCallback(
    async (mode: 'scan' | 'query' | 'get', pk: string, sk: string) => {
      const options = scope.optionsForDispatch();
      if (!activeTableName || options === null) return;
      setItemsLoading(true);
      await itemsReq.run(
        () =>
          queryUserTableItems(
            activeTableName,
            {
              mode,
              ...(pk.trim() ? { pk: pk.trim() } : {}),
              ...(sk.trim() ? { sk: sk.trim() } : {}),
              limit: 100,
            },
            csrfToken,
            options,
          ),
        (res) => {
          setItems(res.items ?? []);
          setItemPage(1);
        },
        (err) => {
          if (!(err instanceof ApiError && err.status === 404)) {
            toast(t('tables.query_failed', undefined, locale), 'error');
          }
          setItems([]);
        },
        () => setItemsLoading(false),
      );
    },
    [activeTableName, csrfToken, itemsReq, scope, toast, locale],
  );

  React.useEffect(() => {
    if (activeTable) void loadItems('scan', '', '');
  }, [activeTable, loadItems]);

  if (!activeTable) {
    return (
      <div className="space-y-4">
        <TableListCard
          tables={tables}
          canCreateTable={canCreateTable}
          loading={loading}
          loadError={tablesError}
          loadedAt={tablesUpdatedAt}
          locale={locale}
          csrfToken={csrfToken}
          selectedTableName={selectedTableName}
          onSelectTableName={onSelectTableName}
          onOpenCreate={() => setCreateOpen(true)}
          onRefresh={loadTables}
        />

        {canCreateTable && (
          <CreateTableSheet
            open={createOpen}
            onOpenChange={setCreateOpen}
            csrfToken={csrfToken}
            locale={locale}
            onCreated={loadTables}
          />
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={() => onSelectTableName(null)} icon={ArrowLeft}>
            {t('user.tables', undefined, locale)}
          </Button>
          <span className="text-muted">/</span>
          <span className="font-code font-semibold text-ink">{activeTable.name}</span>
        </div>

        <Button
          variant="secondary"
          size="sm"
          onClick={() => void loadItems(itemMode, queryPk, querySk)}
          disabled={itemsLoading || branchRequestOptions === null}
          icon={RefreshCw}
        >
          {t('nav.refresh', undefined, locale)}
        </Button>
      </div>

      <BranchTimeTravelBar
        csrfToken={csrfToken}
        locale={locale}
        scope={{ kind: 'table', target: activeTable.name }}
        selectedBranch={selectedBranch}
        onSelectBranch={setSelectedBranch}
        asOfInput={asOfInput}
        onAsOfInputChange={setAsOfInput}
      />

      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as 'items' | 'vector')}>
        <TabsList>
          <TabsTrigger value="items">{t('tables.tab_items', undefined, locale)}</TabsTrigger>
          <TabsTrigger value="vector">{t('tables.tab_vector', undefined, locale)}</TabsTrigger>
        </TabsList>

        <TabsContent value="items" className="space-y-4">
          <TableItemsPanel
            key={scope.key}
            activeTable={activeTable}
            csrfToken={csrfToken}
            locale={locale}
            branchRequestOptions={branchRequestOptions}
            items={items}
            itemsLoading={itemsLoading}
            itemMode={itemMode}
            onItemModeChange={setItemMode}
            queryPk={queryPk}
            onQueryPkChange={setQueryPk}
            querySk={querySk}
            onQuerySkChange={setQuerySk}
            itemPage={itemPage}
            onItemPageChange={setItemPage}
            onRunQuery={() => loadItems(itemMode, queryPk, querySk)}
          />
        </TabsContent>

        <TabsContent value="vector" className="space-y-4">
          <VectorHybridWorkbench
            activeTable={activeTable}
            tableEndpoint={tableEndpoint}
            csrfToken={csrfToken}
            branchRequestOptions={branchRequestOptions}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
