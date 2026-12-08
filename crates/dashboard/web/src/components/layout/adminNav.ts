import { Database, LayoutGrid, Network, ShieldCheck, Workflow } from 'lucide-react';
import type { NavItemDef } from './consoleNav';

export const ADMIN_NAV_ITEMS: readonly NavItemDef[] = [
  { id: 'overview', labelKey: 'nav.overview', label: 'Overview', icon: LayoutGrid },
  { id: 'topology', labelKey: 'nav.topology', label: 'Topology', icon: Network },
  { id: 'data', labelKey: 'nav.data', label: 'Data', icon: Database },
  { id: 'automation', labelKey: 'nav.automation', label: 'Automation', icon: Workflow },
  { id: 'security', labelKey: 'nav.security', label: 'Security', icon: ShieldCheck },
];
