import {
  Cpu,
  Database,
  Layers,
  LayoutGrid,
  Network,
  RefreshCw,
  ShieldCheck,
  Stethoscope,
  Workflow,
} from 'lucide-react';
import * as React from 'react';
import type { AdminPage } from '@/components/layout/ConsoleShell';
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command';
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog';
import { t, type TranslationKey } from '@/lib/i18n';
import type { AgentCardView, TableOverviewView } from '@/lib/types';

export interface AdminQuickOpenDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  nodes: AgentCardView[];
  tables: TableOverviewView[];
  onSelectNav: (page: AdminPage) => void;
  onSelectNode: (agent: AgentCardView) => void;
  onSelectTable: (table: TableOverviewView) => void;
  onOpenDoctor: () => void;
  onRefresh: () => void;
}

const ADMIN_VIEWS: readonly {
  id: AdminPage;
  label: string;
  labelKey: TranslationKey;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: 'overview', labelKey: 'nav.overview', label: 'Overview', icon: LayoutGrid },
  { id: 'topology', labelKey: 'nav.topology', label: 'Topology', icon: Network },
  { id: 'data', labelKey: 'nav.data', label: 'Data', icon: Database },
  { id: 'automation', labelKey: 'nav.automation', label: 'Automation', icon: Workflow },
  { id: 'security', labelKey: 'nav.security', label: 'Security', icon: ShieldCheck },
];

export function AdminQuickOpenDialog({
  open,
  onOpenChange,
  nodes,
  tables,
  onSelectNav,
  onSelectNode,
  onSelectTable,
  onOpenDoctor,
  onRefresh,
}: AdminQuickOpenDialogProps) {
  const runAndClose = React.useCallback(
    (fn: () => void) => {
      onOpenChange(false);
      fn();
    },
    [onOpenChange],
  );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg overflow-hidden p-0 [&>button]:hidden">
        <DialogTitle className="sr-only">{t('quick_open.title')}</DialogTitle>
        <Command className="border-0">
          <CommandInput placeholder={t('quick_open.placeholder')} />
          <CommandList>
            <CommandEmpty>{t('quick_open.empty')}</CommandEmpty>

            <CommandGroup heading={t('quick_open.group_admin_views')}>
              {ADMIN_VIEWS.map((view) => {
                const Icon = view.icon;
                return (
                  <CommandItem
                    key={`admin-${view.id}`}
                    value={`admin ${view.label} ${t(view.labelKey)}`}
                    onSelect={() => runAndClose(() => onSelectNav(view.id))}
                  >
                    <span className="flex items-center gap-2">
                      <Icon className="h-3.5 w-3.5 text-muted" />
                      <span>{view.label}</span>
                    </span>
                    <span className="font-code text-2xs text-subtle">{t('space.admin_short')}</span>
                  </CommandItem>
                );
              })}
            </CommandGroup>

            <CommandSeparator />
            <CommandGroup heading={t('quick_open.group_diagnostics')}>
              <CommandItem
                value="doctor preflight diagnostics health check"
                onSelect={() => runAndClose(onOpenDoctor)}
              >
                <span className="flex items-center gap-2">
                  <Stethoscope className="h-3.5 w-3.5 text-muted" />
                  <span>{t('quick_open.doctor')}</span>
                </span>
                <span className="font-code text-2xs text-subtle">{t('quick_open.tag_ops')}</span>
              </CommandItem>
              <CommandItem value="refresh reload state" onSelect={() => runAndClose(onRefresh)}>
                <span className="flex items-center gap-2">
                  <RefreshCw className="h-3.5 w-3.5 text-muted" />
                  <span>{t('quick_open.refresh')}</span>
                </span>
                <span className="font-code text-2xs text-subtle">{t('quick_open.tag_action')}</span>
              </CommandItem>
            </CommandGroup>

            {nodes.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_nodes')}>
                  {nodes.map((agent) => (
                    <CommandItem
                      key={agent.node_id}
                      value={`node ${agent.node_id} ${agent.rack} ${agent.rpc_addr}`}
                      onSelect={() => runAndClose(() => onSelectNode(agent))}
                    >
                      <span className="flex items-center gap-2">
                        <Cpu className="h-3.5 w-3.5 text-muted" />
                        <span className="font-code">{agent.node_id}</span>
                      </span>
                      <span className="font-code text-2xs text-subtle">{agent.node_state}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {tables.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_tables')}>
                  {tables.map((table) => (
                    <CommandItem
                      key={table.name}
                      value={`table ${table.name}`}
                      onSelect={() => runAndClose(() => onSelectTable(table))}
                    >
                      <span className="flex items-center gap-2">
                        <Layers className="h-3.5 w-3.5 text-muted" />
                        <span className="font-code">{table.name}</span>
                      </span>
                      <span className="tabular-nums text-2xs text-subtle">
                        {t('quick_open.parts', { n: table.partition_count })}
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}
          </CommandList>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
