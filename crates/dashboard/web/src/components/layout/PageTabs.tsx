import type * as React from 'react';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';

export interface PageTab<T extends string> {
  value: T;
  label: string;
}

export interface PageTabsProps<T extends string> {
  value: T;
  onValueChange: (value: T) => void;
  tabs: ReadonlyArray<PageTab<T>>;
  /** Accessible name for the tab list ("Topology sections"). */
  label: string;
  /** Page-level actions, right-aligned on the tab row. */
  actions?: React.ReactNode;
  /** `TabsContent` panels. */
  children: React.ReactNode;
}

/**
 * The one page layout for sectioned pages: tabs on the left, page actions on the
 * right, panels below. The page title lives in the shell header.
 */
export function PageTabs<T extends string>({
  value,
  onValueChange,
  tabs,
  label,
  actions,
  children,
}: PageTabsProps<T>) {
  return (
    <Tabs value={value} onValueChange={(next) => onValueChange(next as T)}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabsList aria-label={label} className="max-w-full overflow-x-auto">
          {tabs.map((tab) => (
            <TabsTrigger key={tab.value} value={tab.value}>
              {tab.label}
            </TabsTrigger>
          ))}
        </TabsList>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </Tabs>
  );
}
