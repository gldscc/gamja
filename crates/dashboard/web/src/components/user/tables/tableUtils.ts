import {
  buildPayloadFilter,
  clampTopK,
  parseMultiVectorInput,
  parseVectorInput,
  type PayloadOpKind,
} from '@/components/shared/vectorQuery';
import {
  MISSING_VALUE,
  formatSchemaTableKey,
  formatTableKey,
  type FormatTableKeyOptions,
  type TableKeySchema,
} from '@/lib/format';
import type {
  TableItemRecord,
  TableKeyAttrView,
  TableOverviewView,
  UserTableKeySpec,
} from '@/lib/types';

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

interface ExampleKeyAttribute {
  name: string;
  kind: UserTableKeySpec['kind'];
  value: string | number;
}

function exampleKeyAttribute(key: TableKeyAttrView, stringValue: string): ExampleKeyAttribute {
  // Overview metadata carries the Rust enum names; creation schemas use DynamoDB tags.
  switch (key.kind) {
    case 'String':
    case 'S':
      return { name: key.name, kind: 'S', value: stringValue };
    case 'Number':
    case 'N':
      return { name: key.name, kind: 'N', value: 1 };
    case 'Binary':
    case 'B':
      return { name: key.name, kind: 'B', value: 'AQ==' }; // One byte, base64-encoded.
    default:
      throw new Error(`Unsupported table key kind: ${key.kind}`);
  }
}

export function exampleTableKeys(table: TableOverviewView): ExampleKeyAttribute[] {
  const keys = [exampleKeyAttribute(table.partition_key, 'item#1')];
  if (table.sort_key) keys.push(exampleKeyAttribute(table.sort_key, 'v1'));
  return keys;
}

export function extractItemKey(
  item: TableItemRecord,
  table: TableKeySchema,
): Record<string, unknown> {
  const names = [table.partition_key.name, table.sort_key?.name].filter(
    (name): name is string => name !== undefined && Object.hasOwn(item, name),
  );
  // fromEntries defines own data properties, even for names such as "__proto__".
  return names.length > 0
    ? Object.fromEntries(names.map((name) => [name, item[name]]))
    : item;
}

export function formatTableItemKey(
  itemOrKey: TableItemRecord | null | undefined,
  table: TableKeySchema,
): string {
  if (!itemOrKey) return MISSING_VALUE;
  return formatSchemaTableKey(extractItemKey(itemOrKey, table), table, USER_TABLE_KEY_FORMAT);
}
