import type { PayloadFilter } from '@/lib/types';

export type PayloadOpKind = 'none' | 'eq' | 'range' | 'booleq' | 'tag';

export function clampTopK(raw: string): number {
  return Math.min(1024, Math.max(1, Number(raw) || 10));
}

export function formatKeyScalar(scalar: unknown): string {
  if (scalar == null || typeof scalar !== 'object') return scalar == null ? '' : String(scalar);
  const obj = scalar as Record<string, unknown>;
  if ('String' in obj) return String(obj.String);
  if ('Number' in obj) return String(obj.Number);
  if ('S' in obj) return String(obj.S);
  if ('N' in obj) return String(obj.N);
  if ('Binary' in obj) return `0x${Array.isArray(obj.Binary) ? obj.Binary.length : 0}B`;
  return JSON.stringify(obj);
}

export function formatTableKey(
  key: Record<string, unknown> | undefined,
  separator = ' · ',
  emptyFallback?: string,
): string {
  if (!key) return '-';
  const pk = formatKeyScalar(key.pk ?? key.partition_key);
  const sk = key.sk ?? key.sort_key;
  if (sk != null) return `${pk}${separator}${formatKeyScalar(sk)}`;
  return pk || (emptyFallback ?? '-');
}

export function formatAttrSummary(val: unknown): string {
  if (val == null || typeof val !== 'object') return String(val ?? '-');
  const obj = val as Record<string, unknown>;
  if ('S' in obj) return String(obj.S);
  if ('N' in obj) return String(obj.N);
  if ('Bool' in obj) return String(obj.Bool);
  if ('Ss' in obj && Array.isArray(obj.Ss)) return `[${obj.Ss.slice(0, 4).join(', ')}]`;
  if ('V' in obj && Array.isArray(obj.V)) return `[vec(${obj.V.length})]`;
  if ('SV' in obj && Array.isArray(obj.SV)) return `[sparse(${obj.SV.length})]`;
  if ('MV' in obj && Array.isArray(obj.MV)) return `[mv(${obj.MV.length})]`;
  return JSON.stringify(obj);
}

export function formatItemPreview(item: Record<string, unknown> | null | undefined): string {
  if (!item) return '-';
  const entries = Object.entries(item)
    .filter(([, v]) => !(v && typeof v === 'object' && ('V' in v || 'MV' in v)))
    .slice(0, 4)
    .map(([k, v]) => `${k}=${formatAttrSummary(v)}`);
  return entries.length > 0 ? entries.join(' · ') : '-';
}

export function parseVectorInput(raw: string): number[] {
  return raw
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isFinite(n));
}

export function parseMultiVectorInput(raw: string, errorMessage: string): number[][] {
  const parsed = JSON.parse(raw) as unknown;
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error(errorMessage);
  }
  return parsed as number[][];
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
  const tags = val
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return { TagContainsAny: { attribute: attr, tags } };
}
