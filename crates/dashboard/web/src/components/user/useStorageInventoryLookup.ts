import { useMemo } from 'react';
import type { ContainerRecord, StorageSpaceKind } from '@/lib/types';

interface InventoryRecord {
  kind: StorageSpaceKind;
  name: string;
  id?: string;
}

interface IndexedRecord<T> {
  record: T;
  position: number;
}

/** Index only the current inventory snapshot, retaining the first match in inventory order. */
export function useStorageInventoryLookup<T extends InventoryRecord>(
  inventory: readonly T[] | undefined,
  kind: ContainerRecord['kind'],
) {
  return useMemo(() => {
    const byName = new Map<string, IndexedRecord<T>>();
    const byId = new Map<string, IndexedRecord<T>>();

    inventory?.forEach((record, position) => {
      if (record.kind !== kind) return;
      const entry = { record, position };
      if (!byName.has(record.name)) byName.set(record.name, entry);
      if (kind === 'share' && record.id !== undefined && !byId.has(record.id)) {
        byId.set(record.id, entry);
      }
    });

    return (name: string, id?: string): T | undefined => {
      const named = byName.get(name);
      const identified = id === undefined ? undefined : byId.get(id);
      // Shares match by either ID or name; preserve the earliest match even if both keys match
      // different records. Bucket identity is name-only.
      return identified && (!named || identified.position < named.position)
        ? identified.record
        : named?.record;
    };
  }, [inventory, kind]);
}
