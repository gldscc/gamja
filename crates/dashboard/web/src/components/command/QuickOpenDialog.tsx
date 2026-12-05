import * as React from 'react';
import {
  Cpu,
  Database,
  Disc,
  FolderOpen,
  HardDrive,
  KeyRound,
  Layers,
  LayoutGrid,
  Network,
  Package,
  RefreshCw,
  ShieldCheck,
  Stethoscope,
  Webhook,
  Workflow,
} from 'lucide-react';
import type { AdminPage, NavPage, UserPage, WorkspaceKind } from '@/components/layout/ConsoleShell';
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command';
import { t, type TranslationKey } from '@/lib/i18n';
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog';
import type { AgentCardView, ShareInfo, TableOverviewView, UserVolume } from '@/lib/types';

export interface QuickOpenDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  isAdmin: boolean;
  nodes: AgentCardView[];
  tables: TableOverviewView[];
  userTables?: TableOverviewView[];
  buckets: string[];
  shares: ShareInfo[];
  repos: string[];
  volumes?: UserVolume[];
  onSelectNav: (workspace: WorkspaceKind, page: NavPage) => void;
  onSelectNode: (agent: AgentCardView) => void;
  onSelectTable: (table: TableOverviewView) => void;
  onSelectUserTable?: (tableName: string) => void;
  onSelectBucket: (bucket: string) => void;
  onSelectShare: (shareId: string) => void;
  onSelectRepo: (repo: string) => void;
  onSelectVolume?: (volumeId: string) => void;
  onOpenDoctor: () => void;
  onRefresh: () => void;
}

const ADMIN_VIEWS: readonly { id: AdminPage; label: string; labelKey: TranslationKey; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'overview', labelKey: 'nav.overview', label: 'Overview', icon: LayoutGrid },
  { id: 'topology', labelKey: 'nav.topology', label: 'Topology', icon: Network },
  { id: 'data', labelKey: 'nav.data', label: 'Data', icon: Database },
  { id: 'automation', labelKey: 'nav.automation', label: 'Automation', icon: Workflow },
  { id: 'security', labelKey: 'nav.security', label: 'Security', icon: ShieldCheck },
];

const USER_VIEWS: readonly { id: UserPage; label: string; labelKey: TranslationKey; keywords: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'buckets', labelKey: 'nav.buckets', label: 'Buckets', keywords: 's3 object storage presign copy', icon: HardDrive },
  { id: 'tables', labelKey: 'nav.tables', label: 'Tables & Vector', keywords: 'dynamodb vector rag hybrid colbert', icon: Database },
  { id: 'files', labelKey: 'nav.files', label: 'File shares', keywords: 'nfs webdav directory mount', icon: FolderOpen },
  { id: 'registry', labelKey: 'nav.registry', label: 'Registry', keywords: 'oci docker images tags manifests', icon: Package },
  { id: 'volumes', labelKey: 'nav.block_volumes', label: 'Block volumes', keywords: 'csi pvc snapshots storageclass', icon: Disc },
  { id: 'webhooks', labelKey: 'nav.webhooks', label: 'Webhooks & CDC', keywords: 'events dlq slack discord hmac', icon: Webhook },
  { id: 'credentials', labelKey: 'nav.credentials', label: 'Credentials', keywords: 'sts rbac endpoints tokens account', icon: KeyRound },
];

export function QuickOpenDialog({
  open,
  onOpenChange,
  isAdmin,
  nodes,
  tables,
  userTables = [],
  buckets,
  shares,
  repos,
  volumes = [],
  onSelectNav,
  onSelectNode,
  onSelectTable,
  onSelectUserTable,
  onSelectBucket,
  onSelectShare,
  onSelectRepo,
  onSelectVolume,
  onOpenDoctor,
  onRefresh,
}: QuickOpenDialogProps) {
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

            {isAdmin && (
              <CommandGroup heading={t('quick_open.group_admin_views')}>
                {ADMIN_VIEWS.map((view) => {
                  const Icon = view.icon;
                  return (
                    <CommandItem
                      key={`admin-${view.id}`}
                      value={`admin ${view.label} ${t(view.labelKey)}`}
                      onSelect={() => runAndClose(() => onSelectNav('admin', view.id))}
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
            )}

            <CommandGroup heading={t('quick_open.group_user_space')}>
              {USER_VIEWS.map((view) => {
                const Icon = view.icon;
                return (
                  <CommandItem
                    key={`user-${view.id}`}
                    value={`user ${view.label} ${t(view.labelKey)} ${view.keywords}`}
                    onSelect={() => runAndClose(() => onSelectNav('user', view.id))}
                  >
                    <span className="flex items-center gap-2">
                      <Icon className="h-3.5 w-3.5 text-muted" />
                      <span>{view.label}</span>
                    </span>
                    <span className="font-code text-2xs text-subtle">{t('space.user_short')}</span>
                  </CommandItem>
                );
              })}
            </CommandGroup>

            {isAdmin && (
              <>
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
              </>
            )}

            {isAdmin && nodes.length > 0 && (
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
                      <span className="font-code text-2xs text-subtle">
                        {agent.node_state}
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {isAdmin && tables.length > 0 && (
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

            {buckets.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_buckets')}>
                  {buckets.map((bucket) => (
                    <CommandItem
                      key={bucket}
                      value={`bucket s3 ${bucket}`}
                      onSelect={() => runAndClose(() => onSelectBucket(bucket))}
                    >
                      <span className="flex items-center gap-2">
                        <HardDrive className="h-3.5 w-3.5 text-muted" />
                        <span className="font-code">{bucket}</span>
                      </span>
                      <span className="font-code text-2xs text-subtle">S3</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {shares.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_shares')}>
                  {shares.map((share) => (
                    <CommandItem
                      key={share.id}
                      value={`share file nfs webdav ${share.name} ${share.id}`}
                      onSelect={() => runAndClose(() => onSelectShare(share.id))}
                    >
                      <span className="flex items-center gap-2">
                        <FolderOpen className="h-3.5 w-3.5 text-muted" />
                        <span>{share.name}</span>
                      </span>
                      <span className="font-code text-2xs text-subtle">NFS</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {repos.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_repos')}>
                  {repos.map((repo) => (
                    <CommandItem
                      key={repo}
                      value={`oci registry repo ${repo}`}
                      onSelect={() => runAndClose(() => onSelectRepo(repo))}
                    >
                      <span className="flex items-center gap-2">
                        <Package className="h-3.5 w-3.5 text-muted" />
                        <span className="font-code">{repo}</span>
                      </span>
                      <span className="font-code text-2xs text-subtle">OCI</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {userTables.length > 0 && onSelectUserTable && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_user_tables')}>
                  {userTables.map((tbl) => (
                    <CommandItem
                      key={`utbl-${tbl.name}`}
                      value={`user table vector ${tbl.name}`}
                      onSelect={() => runAndClose(() => onSelectUserTable(tbl.name))}
                    >
                      <span className="flex items-center gap-2">
                        <Database className="h-3.5 w-3.5 text-muted" />
                        <span className="font-code">{tbl.name}</span>
                      </span>
                      <span className="font-code text-2xs text-subtle">{t('quick_open.tag_table')}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {volumes.length > 0 && onSelectVolume && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_volumes')}>
                  {volumes.map((vol) => (
                    <CommandItem
                      key={`vol-${vol.id}`}
                      value={`volume csi pvc ${vol.id} ${vol.pvc_name ?? ''}`}
                      onSelect={() => runAndClose(() => onSelectVolume(vol.id))}
                    >
                      <span className="flex items-center gap-2">
                        <Disc className="h-3.5 w-3.5 text-muted" />
                        <span className="font-code">{vol.pvc_name || vol.id}</span>
                      </span>
                      <span className="font-code text-2xs text-subtle">CSI</span>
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
