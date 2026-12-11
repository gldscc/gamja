import { formatTableKey } from '@/lib/format';
import type { PayloadFilter, TablePayloadIndexView } from '@/lib/types';

export { formatTableKey };

export type PayloadOpKind = 'none' | 'eq' | 'range' | 'booleq' | 'tag';

export function clampTopK(raw: string): number {
  return Math.min(1024, Math.max(1, Number(raw) || 10));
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

// Accept decimal/scientific notation, not JavaScript-specific coercions such as
// empty strings or hexadecimal literals.
function parseFiniteNumber(raw: string, label: string): number {
  const value = raw.trim();
  const number = Number(value);
  if (
    !/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(value) ||
    !Number.isFinite(number)
  ) {
    throw new Error(`${label} must be a finite number`);
  }
  return number;
}

function isFiniteVectorElement(value: unknown): value is number {
  // The server's vector DTOs use f32. Do not round the submitted elements,
  // but reject numbers that would overflow that representation.
  return typeof value === 'number' && Number.isFinite(Math.fround(value));
}

function validateVector(values: unknown, dimension: number, label: string): number[] {
  if (!Array.isArray(values) || values.length !== dimension) {
    throw new Error(`${label} must contain exactly ${dimension} numbers`);
  }
  if (!values.every(isFiniteVectorElement)) {
    throw new Error(`${label} must contain only finite vector elements`);
  }
  return values;
}

export function parseVectorInput(
  raw: string,
  dimension: number | undefined,
  optional: boolean,
): number[] | null {
  if (raw.trim() === '') {
    if (optional) return null;
    throw new Error('Dense vector is required');
  }
  if (dimension === undefined) throw new Error('Select a dense vector index');
  const values = raw
    .split(',')
    .map((value, i) => parseFiniteNumber(value, `Dense vector element ${i + 1}`));
  return validateVector(values, dimension, 'Dense vector');
}

export function parseMultiVectorInput(
  raw: string,
  dimension: number | undefined,
  errorMessage: string,
): number[][] {
  if (dimension === undefined) throw new Error('Select a multi-vector index');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(errorMessage);
  }
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error(errorMessage);
  }
  return parsed.map((row, i) => validateVector(row, dimension, `Multi-vector row ${i + 1}`));
}

export function buildPayloadFilter(
  attr: string,
  op: PayloadOpKind,
  val: string,
  maxVal: string,
  indexes: readonly TablePayloadIndexView[],
): PayloadFilter | null {
  if (op === 'none') return null;
  const fieldType = indexes.find((index) => index.attribute === attr)?.field_type;
  if (!fieldType) throw new Error('Select an indexed payload attribute');

  if (op === 'eq') {
    if (fieldType === 'Keyword') return { Eq: { attribute: attr, value: val } };
    if (fieldType === 'Numeric') {
      return { Eq: { attribute: attr, value: parseFiniteNumber(val, 'Payload value') } };
    }
    throw new Error('Eq requires a Keyword or Numeric payload attribute');
  }
  if (op === 'booleq') {
    if (fieldType !== 'Bool') throw new Error('BoolEq requires a Bool payload attribute');
    const value = val.trim().toLowerCase();
    if (value !== 'true' && value !== 'false') {
      throw new Error('Payload boolean must be true or false');
    }
    return { BoolEq: { attribute: attr, value: value === 'true' } };
  }
  if (op === 'range') {
    if (fieldType !== 'Numeric') throw new Error('Range requires a Numeric payload attribute');
    const min = val.trim() === '' ? null : parseFiniteNumber(val, 'Payload minimum');
    const max = maxVal.trim() === '' ? null : parseFiniteNumber(maxVal, 'Payload maximum');
    if (min === null && max === null) throw new Error('Payload range requires at least one bound');
    if (min !== null && max !== null && min > max) {
      throw new Error('Payload minimum cannot exceed maximum');
    }
    return { Range: { attribute: attr, min, max } };
  }
  if (fieldType !== 'TagSet') throw new Error('TagContainsAny requires a TagSet payload attribute');
  const tags = val.split(',').map((tag) => tag.trim());
  if (tags.some((tag) => tag === '')) throw new Error('Payload tags must not be empty');
  return { TagContainsAny: { attribute: attr, tags } };
}
