import {
  Database,
  Disc,
  FolderOpen,
  HardDrive,
  KeyRound,
  Package,
  Webhook,
} from 'lucide-react';
import * as React from 'react';
import type { UserPage } from '@/components/layout/ConsoleShell';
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
import type { ShareInfo, TableOverviewView, UserVolume } from '@/lib/types';

export interface UserQuickOpenDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  userTables?: TableOverviewView[];
  buckets: string[];
  shares: ShareInfo[];
  repos: string[];
  volumes?: UserVolume[];
  onSelectNav: (page: UserPage) => void;
  onSelectUserTable?: (tableName: string) => void;
  onSelectBucket: (bucket: string) => void;
  onSelectShare: (shareId: string) => void;
  onSelectRepo: (repo: string) => void;
  onSelectVolume?: (volumeId: string) => void;
}

const USER_VIEWS: readonly {
  id: UserPage;
  label: string;
  labelKey: TranslationKey;
  keywords: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: 'buckets',
    labelKey: 'nav.buckets',
    label: 'Buckets',
    keywords: 's3 object storage presign copy',
    icon: HardDrive,
  },
  {
    id: 'tables',
    labelKey: 'nav.tables',
    label: 'Tables & Vector',
    keywords: 'dynamodb vector rag hybrid colbert',
    icon: Database,
  },
  {
    id: 'files',
    labelKey: 'nav.files',
    label: 'File shares',
    keywords: 'nfs webdav directory mount',
    icon: FolderOpen,
  },
  {
    id: 'registry',
    labelKey: 'nav.registry',
    label: 'Registry',
    keywords: 'oci docker images tags manifests',
    icon: Package,
  },
  {
    id: 'volumes',
    labelKey: 'nav.block_volumes',
    label: 'Block volumes',
    keywords: 'csi pvc snapshots storageclass',
    icon: Disc,
  },
  {
    id: 'webhooks',
    labelKey: 'nav.webhooks',
    label: 'Webhooks & CDC',
    keywords: 'events dlq slack discord hmac',
    icon: Webhook,
  },
  {
    id: 'credentials',
    labelKey: 'nav.credentials',
    label: 'Credentials',
    keywords: 'sts rbac endpoints tokens account',
    icon: KeyRound,
  },
];

export function UserQuickOpenDialog({
  open,
  onOpenChange,
  userTables = [],
  buckets,
  shares,
  repos,
  volumes = [],
  onSelectNav,
  onSelectUserTable,
  onSelectBucket,
  onSelectShare,
  onSelectRepo,
  onSelectVolume,
}: UserQuickOpenDialogProps) {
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

            <CommandGroup heading={t('quick_open.group_user_space')}>
              {USER_VIEWS.map((view) => {
                const Icon = view.icon;
                return (
                  <CommandItem
                    key={`user-${view.id}`}
                    value={`user ${view.label} ${t(view.labelKey)} ${view.keywords}`}
                    onSelect={() => runAndClose(() => onSelectNav(view.id))}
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
                      <span className="font-code text-2xs text-subtle">
                        {t('quick_open.tag_table')}
                      </span>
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
