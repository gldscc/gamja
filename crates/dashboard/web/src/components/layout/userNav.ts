import {
  Database,
  Disc,
  FolderOpen,
  HardDrive,
  KeyRound,
  Package,
  Webhook,
} from 'lucide-react';
import type { NavItemDef } from './consoleNav';

export const USER_NAV_ITEMS: readonly NavItemDef[] = [
  { id: 'buckets', labelKey: 'nav.buckets', label: 'Buckets', icon: HardDrive },
  { id: 'tables', labelKey: 'nav.tables', label: 'Tables & Vector', icon: Database },
  { id: 'files', labelKey: 'nav.files', label: 'File shares', icon: FolderOpen },
  { id: 'registry', labelKey: 'nav.registry', label: 'Registry', icon: Package },
  { id: 'volumes', labelKey: 'nav.block_volumes', label: 'Block volumes', icon: Disc },
  { id: 'webhooks', labelKey: 'nav.webhooks', label: 'Webhooks & CDC', icon: Webhook },
  { id: 'credentials', labelKey: 'nav.credentials', label: 'Credentials', icon: KeyRound },
];
