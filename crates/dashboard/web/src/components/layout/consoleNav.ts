import type * as React from 'react';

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
