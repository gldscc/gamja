import type { PayloadFilter, TableItemRecord, TableOverviewView } from '@/lib/types';

export type VectorMode = 'dense_rabitq4' | 'bm25_rrf' | 'colbert_maxsim';
export type PayloadOpKind = 'none' | 'eq' | 'range' | 'booleq' | 'tag';

export function formatKeyScalar(scalar: unknown): string {
  if (scalar == null || typeof scalar !== 'object') return scalar == null ? '' : String(scalar);
  const obj = scalar as Record<string, unknown>;
  if ('String' in obj) return String(obj.String);
  if ('Number' in obj) return String(obj.Number);
  if ('S' in obj) return String(obj.S);
  if ('N' in obj) return String(obj.N);
  return JSON.stringify(obj);
}

export function formatTableKey(key: Record<string, unknown> | undefined): string {
  if (!key) return '-';
  const pk = formatKeyScalar(key.pk ?? key.partition_key);
  const sk = key.sk ?? key.sort_key;
  return sk != null ? `${pk} / ${formatKeyScalar(sk)}` : pk || JSON.stringify(key);
}

export function parseVectorInput(raw: string): number[] {
  return raw
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isFinite(n));
}

export function buildPayloadFilter(
  attr: string,
  op: PayloadOpKind,
  val: string,
  maxVal: string,
): PayloadFilter | null {
  if (!attr || op === 'none') return null;
  if (op === 'eq') {
    const asNum = Number(val);
    return {
      Eq: {
        attribute: attr,
        value: val.trim() !== '' && Number.isFinite(asNum) ? asNum : val.trim(),
      },
    };
  }
  if (op === 'booleq') {
    return { BoolEq: { attribute: attr, value: val.trim().toLowerCase() === 'true' } };
  }
  if (op === 'range') {
    const min = val.trim() === '' ? null : Number(val);
    const max = maxVal.trim() === '' ? null : Number(maxVal);
    return {
      Range: {
        attribute: attr,
        min: min !== null && Number.isFinite(min) ? min : null,
        max: max !== null && Number.isFinite(max) ? max : null,
      },
    };
  }
  return {
    TagContainsAny: {
      attribute: attr,
      tags: val
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    },
  };
}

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
