import { describe, expect, it } from 'vitest';
import {
  MISSING_VALUE,
  byteText,
  compact,
  duration,
  formatKeyScalar,
  formatTableKey,
  formatUnixUtc,
  formatUsageBytes,
  formatUsageCount,
  percent,
  statusLabel,
  statusTone,
  utcTimestamp,
} from '@/lib/format';
import { formatTableKey as reExportedVectorFormatTableKey } from '@/components/shared/vectorQuery';
import {
  USER_TABLE_KEY_FORMAT,
  formatTableKey as reExportedTableFormatTableKey,
} from '@/components/user/tables/tableUtils';

describe('lib/format.ts SSOT formatters', () => {
  describe('formatUnixUtc & utcTimestamp', () => {
    it('formats unix timestamps in seconds without UTC suffix', () => {
      expect(formatUnixUtc(1_700_000_000)).toBe('2023-11-14 22:13:20');
      expect(formatUnixUtc(1)).toBe('1970-01-01 00:00:01');
    });

    it('returns MISSING_VALUE for invalid or non-positive unix timestamps', () => {
      expect(formatUnixUtc(0)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(-10)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(Number.NaN)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(Number.POSITIVE_INFINITY)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(null)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(undefined)).toBe(MISSING_VALUE);
    });

    it('formats millisecond timestamps with UTC suffix', () => {
      expect(utcTimestamp(1_700_000_000_000)).toBe('2023-11-14 22:13:20 UTC');
      expect(utcTimestamp(0)).toBe(MISSING_VALUE);
      expect(utcTimestamp(null)).toBe(MISSING_VALUE);
    });
  });

  describe('formatKeyScalar & formatTableKey', () => {
    it('formats primitive, DynamoDB/Gamja typed scalar wrappers, and binary payloads', () => {
      expect(formatKeyScalar('doc#1')).toBe('doc#1');
      expect(formatKeyScalar(42)).toBe('42');
      expect(formatKeyScalar(null)).toBe('');
      expect(formatKeyScalar(undefined)).toBe('');
      expect(formatKeyScalar({ String: 'alpha' })).toBe('alpha');
      expect(formatKeyScalar({ Number: 99 })).toBe('99');
      expect(formatKeyScalar({ S: 'beta' })).toBe('beta');
      expect(formatKeyScalar({ N: '123' })).toBe('123');
      expect(formatKeyScalar({ Binary: [1, 2, 3, 4] })).toBe('0x4B');
      expect(formatKeyScalar({ Binary: 'invalid' })).toBe('0x0B');
      expect(formatKeyScalar({ custom: true })).toBe('{"custom":true}');
    });

    it('formats partition and sort keys with default or custom separator', () => {
      expect(formatTableKey(undefined)).toBe(MISSING_VALUE);
      expect(formatTableKey(null)).toBe(MISSING_VALUE);
      expect(formatTableKey({ pk: 'doc#1' })).toBe('doc#1');
      expect(formatTableKey({ partition_key: { S: 'user#7' } })).toBe('user#7');
      expect(formatTableKey({ pk: { String: 'doc#1' }, sk: { Number: 2 } })).toBe('doc#1 · 2');
      expect(formatTableKey({ partition_key: 'a', sort_key: 'b' }, USER_TABLE_KEY_FORMAT)).toBe(
        'a / b',
      );
      expect(formatTableKey({ pk: 'doc#1', sk: 0 }, { separator: ' / ' })).toBe('doc#1 / 0');
    });

    it('respects emptyFallback and fallbackToJson for custom-named table keys', () => {
      const customKey = { tenant_id: { S: 't1' } };
      expect(formatTableKey(customKey)).toBe(MISSING_VALUE);
      expect(formatTableKey(customKey, { emptyFallback: 'none' })).toBe('none');
      expect(formatTableKey(customKey, { fallbackToJson: true })).toBe(JSON.stringify(customKey));
      expect(formatTableKey(customKey, USER_TABLE_KEY_FORMAT)).toBe(JSON.stringify(customKey));
    });

    it('re-exports the same SSOT formatTableKey reference in vectorQuery and tableUtils', () => {
      expect(reExportedVectorFormatTableKey).toBe(formatTableKey);
      expect(reExportedTableFormatTableKey).toBe(formatTableKey);
    });
  });

  describe('numeric, usage, and status formatters', () => {
    it('formats bytes, usage, percentages, compact numbers, durations, and status badges', () => {
      expect(byteText(1024)).toBe('1.0 KiB');
      expect(byteText(1000, true)).toBe('1.0 KB');
      expect(byteText(-1)).toBe(MISSING_VALUE);
      expect(formatUsageBytes(2048, true)).toBe('>= 2.0 KiB');
      expect(formatUsageCount(1500, true)).toBe('>= 1,500');
      expect(percent(25, 100)).toBe(25);
      expect(percent(150, 100)).toBe(100);
      expect(percent(5, 0)).toBe(0);
      expect(compact(1_500_000)).toBe('1.5m');
      expect(compact(2_500)).toBe('2.5k');
      expect(duration(45)).toBe('45s');
      expect(duration(3_660)).toBe('1h 1m');
      expect(statusLabel('ready')).toBe('Ready');
      expect(statusTone('ready')).toBe('solid');
      expect(statusTone('fenced')).toBe('danger');
      expect(statusTone('degraded')).toBe('warn');
      expect(statusTone(null)).toBe('outline');
    });
  });
});
