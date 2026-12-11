import * as React from 'react';
import { ArrowLeft, RefreshCw } from 'lucide-react';
import { BranchTimeTravelBar, parseAsOfMs } from '@/components/shared/BranchTimeTravelBar';
import { useToast } from '@/components/shared/notifications';
import { CreateTableSheet } from '@/components/user/tables/CreateTableSheet';
import { TableItemsPanel } from '@/components/user/tables/TableItemsPanel';
import { TableListCard } from '@/components/user/tables/TableListCard';
import { VectorHybridWorkbench } from '@/components/user/tables/VectorHybridWorkbench';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { loadUserTablesInventory } from '@/hooks/useUserInventory';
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
  const [tableEndpoint, setTableEndpoint] = React.useState<string>('');
  const [loading, setLoading] = React.useState(true);
  const [tablesError, setTablesError] = React.useState<Error | null>(null);
  const [tablesUpdatedAt, setTablesUpdatedAt] = React.useState<number | null>(null);
  const [createOpen, setCreateOpen] = React.useState(false);

  const [activeTab, setActiveTab] = React.useState<'items' | 'vector'>('items');
  const [selectedBranch, setSelectedBranch] = React.useState('main');
  const [asOfInput, setAsOfInput] = React.useState('');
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
      () => Promise.all([loadUserTablesInventory(), settle(getUserEndpoints())]),
      ([list, epRes]) => {
        setTables(list);
        setTablesError(null);
        setTablesUpdatedAt(Date.now());
        onTablesLoaded?.(list);
        // The endpoint is advisory display text: on failure keep the last known value.
        const ep = epRes.ok ? epRes.value : null;
        if (ep?.table || ep?.dynamodb) {
          setTableEndpoint(ep.table || ep.dynamodb || '');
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

  const parsedAsOf = React.useMemo(() => parseAsOfMs(asOfInput), [asOfInput]);

  const branchRequestOptions = React.useMemo(() => {
    const asOfMs = parsedAsOf.kind === 'valid' ? parsedAsOf.value : undefined;
    const hasBranch = Boolean(selectedBranch && selectedBranch !== 'main');
    if (!hasBranch && asOfMs === undefined) return undefined;
    return {
      ...(hasBranch ? { branchName: selectedBranch } : {}),
      ...(asOfMs !== undefined ? { asOfMs } : {}),
    };
  }, [selectedBranch, parsedAsOf]);

  const loadItems = React.useCallback(
    async (tableName: string, mode: 'scan' | 'query' | 'get', pk: string, sk: string) => {
      if (parsedAsOf.kind === 'invalid') {
        itemsReq.invalidate();
        setItemsLoading(false);
        return;
      }
      setItemsLoading(true);
      await itemsReq.run(
        () =>
          queryUserTableItems(
            tableName,
            {
              mode,
              ...(pk.trim() ? { pk: pk.trim() } : {}),
              ...(sk.trim() ? { sk: sk.trim() } : {}),
              limit: 100,
            },
            csrfToken,
            branchRequestOptions,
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
    [branchRequestOptions, csrfToken, itemsReq, parsedAsOf, toast, locale],
  );

  React.useEffect(() => {
    setSelectedBranch('main');
    setAsOfInput('');
  }, [selectedTableName]);

  React.useEffect(() => {
    if (!activeTable) {
      itemsReq.invalidate();
      setItemsLoading(false);
      setItems([]);
      return;
    }
    void loadItems(activeTable.name, 'scan', '', '');
  }, [activeTable, itemsReq, loadItems]);

  if (!activeTable) {
    return (
      <div className="space-y-4">
        <TableListCard
          tables={tables}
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

        <CreateTableSheet
          open={createOpen}
          onOpenChange={setCreateOpen}
          csrfToken={csrfToken}
          locale={locale}
          onCreated={loadTables}
        />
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
          onClick={() => void loadItems(activeTable.name, itemMode, queryPk, querySk)}
          disabled={itemsLoading}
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
            onRunQuery={() => loadItems(activeTable.name, itemMode, queryPk, querySk)}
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
