import type * as React from 'react';
import type { DetailNodeAction, DetailTarget } from '@/components/shared/DetailSheet';
import type {
  AdminOpPreviewReply,
  AutopilotContext,
  ConsoleAdminOp,
  ShareInfo,
  TableOverviewView,
  UserVolume,
} from '@/lib/types';

export interface UserSelectionState {
  bucket: string | null;
  tableName: string | null;
  shareId: string | null;
  repo: string | null;
  volumeId: string | null;
}

export interface UserInventoryData {
  buckets: string[];
  tables: TableOverviewView[];
  shares: ShareInfo[];
  repos: string[];
  volumes: UserVolume[];
}

export interface AdminOverlayController {
  quickOpen: boolean;
  setQuickOpen: React.Dispatch<React.SetStateAction<boolean>>;
  doctorOpen: boolean;
  setDoctorOpen: React.Dispatch<React.SetStateAction<boolean>>;
  detailTarget: DetailTarget | null;
  detailOpen: boolean;
  setDetailOpen: React.Dispatch<React.SetStateAction<boolean>>;
  guardedOpen: boolean;
  setGuardedOpen: React.Dispatch<React.SetStateAction<boolean>>;
  pendingOp: ConsoleAdminOp | null;
  pendingPreview: AdminOpPreviewReply | null;
  pilotOpen: boolean;
  setPilotOpen: React.Dispatch<React.SetStateAction<boolean>>;
  attachedPilotTarget: AutopilotContext | null;
  clearAttachedPilotTarget: () => void;
  resetPilotOverlays: () => void;
  openDetail: (target: DetailTarget) => void;
  triggerAdminOp: (op: ConsoleAdminOp) => Promise<void>;
  handleDetailNodeAction: (action: DetailNodeAction, targetId: string) => void;
  handleDetailTableAction: (
    action: 'table_split_partition' | 'table_compact_vectors',
    table: TableOverviewView,
  ) => void;
  handleAskPilotFromDetail: (context: AutopilotContext) => void;
}
