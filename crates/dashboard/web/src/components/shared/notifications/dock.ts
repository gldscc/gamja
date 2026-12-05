import * as React from 'react';

/**
 * What the Pilot widget currently occupies in the bottom-right corner. The notification
 * stack owns its own position; Pilot only reports this footprint so the stack can sit
 * above the launcher or beside the open panel instead of covering them.
 */
export type DockFootprint = 'none' | 'launcher' | 'panel';

/** Stack placement per footprint. Keep in sync with the PilotWidget launcher and panel geometry. */
export const DOCK_POSITION_CLASSES: Record<DockFootprint, string> = {
  none: 'right-4 bottom-4',
  // Launcher: bottom-4 + h-10, plus a 1rem gap.
  launcher: 'right-4 bottom-18',
  // Panel: 392px wide at right-3 on lg+; below lg it spans most of the width, so move to the top.
  panel: 'top-4 right-4 lg:top-auto lg:right-[calc(392px+1.5rem)] lg:bottom-3',
};

export const DockReportContext = React.createContext<((footprint: DockFootprint) => void) | null>(null);

/**
 * Report the caller's bottom-right footprint while mounted. A no-op outside the
 * notification provider, so components that report stay renderable on their own.
 */
export function useDockFootprint(footprint: DockFootprint): void {
  const report = React.useContext(DockReportContext);
  React.useEffect(() => {
    if (!report) return undefined;
    report(footprint);
    return () => report('none');
  }, [report, footprint]);
}
