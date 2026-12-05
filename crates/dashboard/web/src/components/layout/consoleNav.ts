import type * as React from 'react';
import {
  Database,
  Disc,
  FolderOpen,
  HardDrive,
  KeyRound,
  LayoutGrid,
  Network,
  Package,
  ShieldCheck,
  Webhook,
  Workflow,
} from 'lucide-react';

export type WorkspaceKind = 'admin' | 'user';
export type AdminPage = 'overview' | 'topology' | 'data' | 'automation' | 'security';
export type UserPage =
  | 'buckets'
  | 'tables'
  | 'files'
  | 'registry'
  | 'volumes'
  | 'webhooks'
  | 'credentials';
export type NavPage = AdminPage | UserPage;

export interface NavItemDef {
  id: NavPage;
  labelKey?: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const ADMIN_NAV_ITEMS: readonly NavItemDef[] = [
  { id: 'overview', labelKey: 'nav.overview', label: 'Overview', icon: LayoutGrid },
  { id: 'topology', labelKey: 'nav.topology', label: 'Topology', icon: Network },
  { id: 'data', labelKey: 'nav.data', label: 'Data', icon: Database },
  { id: 'automation', labelKey: 'nav.automation', label: 'Automation', icon: Workflow },
  { id: 'security', labelKey: 'nav.security', label: 'Security', icon: ShieldCheck },
];

export const USER_NAV_ITEMS: readonly NavItemDef[] = [
  { id: 'buckets', labelKey: 'nav.buckets', label: 'Buckets', icon: HardDrive },
  { id: 'tables', labelKey: 'nav.tables', label: 'Tables & Vector', icon: Database },
  { id: 'files', labelKey: 'nav.files', label: 'File shares', icon: FolderOpen },
  { id: 'registry', labelKey: 'nav.registry', label: 'Registry', icon: Package },
  { id: 'volumes', labelKey: 'nav.block_volumes', label: 'Block volumes', icon: Disc },
  { id: 'webhooks', labelKey: 'nav.webhooks', label: 'Webhooks & CDC', icon: Webhook },
  { id: 'credentials', labelKey: 'nav.credentials', label: 'Credentials', icon: KeyRound },
];
