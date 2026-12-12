import { ChevronDown, ChevronRight, Database, Server, Table2 } from 'lucide-react';
import { cn } from '@/lib/utils';
import type { DataSourceCollection, DataSourceContainer } from '@/lib/types/rdb';

export interface RdbTreePanelProps {
  containers: DataSourceContainer[];
  expandedDatabases: Record<string, boolean>;
  collectionsByDb: Record<string, DataSourceCollection[]>;
  loadingDb: string | null;
  selectedCollection: DataSourceCollection | null;
  onToggleDatabase: (database: string) => void;
  onSelectCollection: (collection: DataSourceCollection) => void;
}

export function RdbTreePanel({
  containers,
  expandedDatabases,
  collectionsByDb,
  loadingDb,
  selectedCollection,
  onToggleDatabase,
  onSelectCollection,
}: RdbTreePanelProps) {
  const clusters = containers.filter((c) => c.kind === 'cluster');
  const databases = containers.filter((c) => c.kind === 'database');

  if (containers.length === 0) {
    return (
      <div className="rounded-lg border border-line bg-surface p-4 text-xs text-ink-3">
        Connect to an RDB cluster to browse databases, schemas, and tables.
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-line bg-surface p-3 space-y-2" aria-label="RDB object tree">
      {clusters.map((cluster) => (
        <div key={cluster.id} className="flex items-center gap-1.5 text-xs font-semibold text-ink">
          <Server className="h-3.5 w-3.5 text-ink-3" />
          <span>{cluster.name}</span>
        </div>
      ))}

      <div className="space-y-1 pl-1">
        {databases.map((db) => {
          const isOpen = Boolean(expandedDatabases[db.id]);
          const tables = collectionsByDb[db.id] ?? [];
          const bySchema = new Map<string, DataSourceCollection[]>();
          for (const tbl of tables) {
            const sch = tbl.namespace || 'public';
            const list = bySchema.get(sch) ?? [];
            list.push(tbl);
            bySchema.set(sch, list);
          }

          return (
            <div key={db.id} className="space-y-1">
              <button
                type="button"
                onClick={() => onToggleDatabase(db.id)}
                className="flex w-full items-center gap-1.5 rounded px-2 py-1 text-left text-xs font-medium text-ink hover:bg-canvas"
              >
                {isOpen ? (
                  <ChevronDown className="h-3.5 w-3.5 text-ink-3" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5 text-ink-3" />
                )}
                <Database className="h-3.5 w-3.5 text-ink-3" />
                <span className="truncate">{db.name}</span>
              </button>

              {isOpen && (
                <div className="space-y-1 pl-5">
                  {loadingDb === db.id && (
                    <div className="px-2 py-1 text-2xs text-ink-3">Loading tables…</div>
                  )}
                  {loadingDb !== db.id && tables.length === 0 && (
                    <div className="px-2 py-1 text-2xs text-ink-3">No user tables</div>
                  )}
                  {Array.from(bySchema.entries()).map(([schemaName, schemaTables]) => (
                    <div key={schemaName} className="space-y-0.5">
                      <div className="px-2 py-0.5 text-2xs font-medium uppercase tracking-wide text-ink-3">
                        {schemaName}
                      </div>
                      {schemaTables.map((tbl) => {
                        const active =
                          selectedCollection?.container_id === tbl.container_id &&
                          selectedCollection?.id === tbl.id;
                        return (
                          <button
                            key={tbl.id}
                            type="button"
                            onClick={() => onSelectCollection(tbl)}
                            className={cn(
                              'flex w-full items-center gap-1.5 rounded px-2 py-1 text-left text-xs transition-colors',
                              active
                                ? 'bg-accent-bg font-medium text-accent-strong'
                                : 'text-ink-2 hover:bg-canvas hover:text-ink',
                            )}
                          >
                            <Table2 className="h-3.5 w-3.5 shrink-0" />
                            <span className="truncate">{tbl.name}</span>
                          </button>
                        );
                      })}
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
