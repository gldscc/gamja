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

const ADMIN_VIEWS: readonly { id: AdminPage; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutGrid },
  { id: 'topology', label: 'Topology', icon: Network },
  { id: 'data', label: 'Data', icon: Database },
  { id: 'automation', label: 'Automation', icon: Workflow },
  { id: 'security', label: 'Security', icon: ShieldCheck },
];

const USER_VIEWS: readonly { id: UserPage; label: string; keywords: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'buckets', label: 'Buckets', keywords: 's3 object storage presign copy', icon: HardDrive },
  { id: 'tables', label: 'Tables & Vector', keywords: 'dynamodb vector rag hybrid colbert', icon: Database },
  { id: 'files', label: 'File shares', keywords: 'nfs webdav directory mount', icon: FolderOpen },
  { id: 'registry', label: 'Registry', keywords: 'oci docker images tags manifests', icon: Package },
  { id: 'volumes', label: 'Block volumes', keywords: 'csi pvc snapshots storageclass', icon: Disc },
  { id: 'webhooks', label: 'Webhooks & CDC', keywords: 'events dlq slack discord hmac', icon: Webhook },
  { id: 'credentials', label: 'Credentials', keywords: 'sts rbac endpoints tokens account', icon: KeyRound },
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
        <DialogTitle className="sr-only">Quick Open</DialogTitle>
        <Command className="border-0">
          <CommandInput placeholder="Jump to views, nodes, tables, buckets, shares, or Doctor..." />
          <CommandList>
            <CommandEmpty>No matching targets found.</CommandEmpty>

            {isAdmin && (
              <CommandGroup heading="Admin Views">
                {ADMIN_VIEWS.map((view) => {
                  const Icon = view.icon;
                  return (
                    <CommandItem
                      key={`admin-${view.id}`}
                      value={`admin ${view.label}`}
                      onSelect={() => runAndClose(() => onSelectNav('admin', view.id))}
                    >
                      <span className="flex items-center gap-2">
                        <Icon className="h-3.5 w-3.5 text-[#595959]" />
                        <span>{view.label}</span>
                      </span>
                      <span className="font-mono-gamja text-[11px] text-[#666666]">Admin</span>
                    </CommandItem>
                  );
                })}
              </CommandGroup>
            )}

            <CommandGroup heading="User Space">
              {USER_VIEWS.map((view) => {
                const Icon = view.icon;
                return (
                  <CommandItem
                    key={`user-${view.id}`}
                    value={`user ${view.label} ${view.keywords}`}
                    onSelect={() => runAndClose(() => onSelectNav('user', view.id))}
                  >
                    <span className="flex items-center gap-2">
                      <Icon className="h-3.5 w-3.5 text-[#595959]" />
                      <span>{view.label}</span>
                    </span>
                    <span className="font-mono-gamja text-[11px] text-[#666666]">User</span>
                  </CommandItem>
                );
              })}
            </CommandGroup>

            {isAdmin && (
              <>
                <CommandSeparator />
                <CommandGroup heading="Diagnostics & Actions">
                  <CommandItem
                    value="doctor preflight diagnostics health check"
                    onSelect={() => runAndClose(onOpenDoctor)}
                  >
                    <span className="flex items-center gap-2">
                      <Stethoscope className="h-3.5 w-3.5 text-[#595959]" />
                      <span>Doctor Diagnostics</span>
                    </span>
                    <span className="font-mono-gamja text-[11px] text-[#666666]">Ops</span>
                  </CommandItem>
                  <CommandItem value="refresh reload state" onSelect={() => runAndClose(onRefresh)}>
                    <span className="flex items-center gap-2">
                      <RefreshCw className="h-3.5 w-3.5 text-[#595959]" />
                      <span>Refresh Telemetry</span>
                    </span>
                    <span className="font-mono-gamja text-[11px] text-[#666666]">Action</span>
                  </CommandItem>
                </CommandGroup>
              </>
            )}

            {isAdmin && nodes.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading="Cluster Nodes">
                  {nodes.map((agent) => (
                    <CommandItem
                      key={agent.node_id}
                      value={`node ${agent.node_id} ${agent.rack} ${agent.rpc_addr}`}
                      onSelect={() => runAndClose(() => onSelectNode(agent))}
                    >
                      <span className="flex items-center gap-2">
                        <Cpu className="h-3.5 w-3.5 text-[#595959]" />
                        <span className="font-mono-gamja">{agent.node_id}</span>
                      </span>
                      <span className="font-mono-gamja text-[11px] text-[#666666]">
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
                <CommandGroup heading="Tables">
                  {tables.map((table) => (
                    <CommandItem
                      key={table.name}
                      value={`table ${table.name}`}
                      onSelect={() => runAndClose(() => onSelectTable(table))}
                    >
                      <span className="flex items-center gap-2">
                        <Layers className="h-3.5 w-3.5 text-[#595959]" />
                        <span className="font-mono-gamja">{table.name}</span>
                      </span>
                      <span className="font-mono-gamja text-[11px] text-[#666666]">
                        {table.partition_count} parts
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {buckets.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading="S3 Buckets">
                  {buckets.map((bucket) => (
                    <CommandItem
                      key={bucket}
                      value={`bucket s3 ${bucket}`}
                      onSelect={() => runAndClose(() => onSelectBucket(bucket))}
                    >
                      <span className="flex items-center gap-2">
                        <HardDrive className="h-3.5 w-3.5 text-[#595959]" />
                        <span className="font-mono-gamja">{bucket}</span>
                      </span>
                      <span className="font-mono-gamja text-[11px] text-[#666666]">S3</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {shares.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading="File Shares">
                  {shares.map((share) => (
                    <CommandItem
                      key={share.id}
                      value={`share file nfs webdav ${share.name} ${share.id}`}
                      onSelect={() => runAndClose(() => onSelectShare(share.id))}
                    >
                      <span className="flex items-center gap-2">
                        <FolderOpen className="h-3.5 w-3.5 text-[#595959]" />
                        <span>{share.name}</span>
                      </span>
                      <span className="font-mono-gamja text-[11px] text-[#666666]">NFS</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {repos.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading="OCI Repositories">
                  {repos.map((repo) => (
                    <CommandItem
                      key={repo}
                      value={`oci registry repo ${repo}`}
                      onSelect={() => runAndClose(() => onSelectRepo(repo))}
                    >
                      <span className="flex items-center gap-2">
                        <Package className="h-3.5 w-3.5 text-[#595959]" />
                        <span className="font-mono-gamja">{repo}</span>
                      </span>
                      <span className="font-mono-gamja text-[11px] text-[#666666]">OCI</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {userTables.length > 0 && onSelectUserTable && (
              <>
                <CommandSeparator />
                <CommandGroup heading="User Tables">
                  {userTables.map((tbl) => (
                    <CommandItem
                      key={`utbl-${tbl.name}`}
                      value={`user table vector ${tbl.name}`}
                      onSelect={() => runAndClose(() => onSelectUserTable(tbl.name))}
                    >
                      <span className="flex items-center gap-2">
                        <Database className="h-3.5 w-3.5 text-[#595959]" />
                        <span className="font-mono-gamja">{tbl.name}</span>
                      </span>
                      <span className="font-mono-gamja text-[11px] text-[#666666]">Table</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {volumes.length > 0 && onSelectVolume && (
              <>
                <CommandSeparator />
                <CommandGroup heading="Block Volumes">
                  {volumes.map((vol) => (
                    <CommandItem
                      key={`vol-${vol.id}`}
                      value={`volume csi pvc ${vol.id} ${vol.pvc_name ?? ''}`}
                      onSelect={() => runAndClose(() => onSelectVolume(vol.id))}
                    >
                      <span className="flex items-center gap-2">
                        <Disc className="h-3.5 w-3.5 text-[#595959]" />
                        <span className="font-mono-gamja">{vol.pvc_name || vol.id}</span>
                      </span>
                      <span className="font-mono-gamja text-[11px] text-[#666666]">CSI</span>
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
