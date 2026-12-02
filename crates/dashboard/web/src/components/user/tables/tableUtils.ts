import {
  buildPayloadFilter,
  clampTopK,
  parseMultiVectorInput,
  parseVectorInput,
  type PayloadOpKind,
} from '@/components/shared/vectorQuery';
import { formatTableKey, type FormatTableKeyOptions } from '@/lib/format';
import type { TableItemRecord, TableOverviewView } from '@/lib/types';

export type VectorMode = 'dense_rabitq4' | 'bm25_rrf' | 'colbert_maxsim';

export const USER_TABLE_KEY_FORMAT: FormatTableKeyOptions = {
  separator: ' / ',
  fallbackToJson: true,
};

export {
  buildPayloadFilter,
  clampTopK,
  formatTableKey,
  parseMultiVectorInput,
  parseVectorInput,
  type PayloadOpKind,
};

export function extractItemKey(
  item: TableItemRecord,
  table: TableOverviewView,
): Record<string, unknown> {
  const pkName = table.partition_key.name;
  const skName = table.sort_key?.name;
  const out: Record<string, unknown> = {};
  if (pkName in item) out[pkName] = item[pkName];
  if (skName && skName in item) out[skName] = item[skName];
  return Object.keys(out).length > 0 ? out : item;
}
