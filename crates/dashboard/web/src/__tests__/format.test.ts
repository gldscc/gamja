import { describe, expect, it } from 'vitest';
import {
  MISSING_VALUE,
  byteText,
  bytes,
  compact,
  duration,
  extractNormalizedTableKey,
  formatKeyScalar,
  formatNormalizedTableKey,
  formatSchemaTableKey,
  formatTableKey,
  formatUnixUtc,
  formatUsageBytes,
  formatUsageCount,
  latency,
  number,
  percent,
  statusLabel,
  statusTone,
  timeLabel,
  utcTimestamp,
} from '@/lib/format';
import { DICT, t } from '@/lib/i18n';
import { formatTableKey as reExportedVectorFormatTableKey } from '@/components/shared/vectorQuery';
import {
  USER_TABLE_KEY_FORMAT,
  extractItemKey,
  formatTableItemKey,
  formatTableKey as reExportedTableFormatTableKey,
} from '@/components/user/tables/tableUtils';

describe('lib/format.ts SSOT formatters', () => {
  const maxDateMs = 8_640_000_000_000_000;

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
      expect(utcTimestamp(-1)).toBe(MISSING_VALUE);
      expect(utcTimestamp(Number.NaN)).toBe(MISSING_VALUE);
      expect(utcTimestamp(Number.POSITIVE_INFINITY)).toBe(MISSING_VALUE);
      expect(utcTimestamp(null)).toBe(MISSING_VALUE);
      expect(utcTimestamp(undefined)).toBe(MISSING_VALUE);
    });

    it('formats the last representable timestamps without truncating the expanded ISO year', () => {
      expect(utcTimestamp(maxDateMs - 1)).toBe('+275760-09-12 23:59:59 UTC');
      expect(utcTimestamp(maxDateMs)).toBe('+275760-09-13 00:00:00 UTC');
      expect(formatUnixUtc(maxDateMs / 1000 - 1)).toBe('+275760-09-12 23:59:59');
      expect(formatUnixUtc(maxDateMs / 1000)).toBe('+275760-09-13 00:00:00');
    });

    it('returns MISSING_VALUE for finite overflow, including after seconds conversion', () => {
      expect(utcTimestamp(maxDateMs + 1)).toBe(MISSING_VALUE);
      expect(utcTimestamp(Number.MAX_VALUE)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(maxDateMs / 1000 + 1)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(Number.MAX_VALUE)).toBe(MISSING_VALUE);
    });
  });

  describe('timeLabel', () => {
    it('returns MISSING_VALUE for invalid dates at either end of the range', () => {
      for (const ms of [
        -maxDateMs - 1,
        maxDateMs + 1,
        Number.NaN,
        Number.NEGATIVE_INFINITY,
        Number.POSITIVE_INFINITY,
      ]) {
        expect(timeLabel(ms)).toBe(MISSING_VALUE);
      }
    });

    it('preserves local time labels for valid dates, including the epoch and both endpoints', () => {
      for (const ms of [-maxDateMs, 0, maxDateMs]) {
        expect(timeLabel(ms)).toMatch(/^\d{2}:\d{2}$/);
      }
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

    it('never omits custom-named key parts when formatTableKey receives mixed-name objects without a schema', () => {
      const pkCustomSk = { pk: 'doc#1', version: 'v2' };
      const customPkSk = { tenant_id: 'acme', sk: 'item#1' };
      const duplicatePkAliases = { pk: 'a', partition_key: 'b' };
      const skOnly = { sk: 'item#1' };

      expect(formatTableKey(pkCustomSk)).toBe(MISSING_VALUE);
      expect(formatTableKey(customPkSk)).toBe(MISSING_VALUE);
      expect(formatTableKey(duplicatePkAliases)).toBe(MISSING_VALUE);
      expect(formatTableKey(skOnly)).toBe(MISSING_VALUE);

      expect(formatTableKey(pkCustomSk, USER_TABLE_KEY_FORMAT)).toBe(JSON.stringify(pkCustomSk));
      expect(formatTableKey(customPkSk, USER_TABLE_KEY_FORMAT)).toBe(JSON.stringify(customPkSk));
      expect(formatTableKey(duplicatePkAliases, USER_TABLE_KEY_FORMAT)).toBe(
        JSON.stringify(duplicatePkAliases),
      );
      expect(formatTableKey(skOnly, USER_TABLE_KEY_FORMAT)).toBe(JSON.stringify(skOnly));
      expect(formatTableKey({ pk: 'doc#1', sk: null }, USER_TABLE_KEY_FORMAT)).toBe('doc#1');
      expect(formatTableKey({ partition_key: '' }, USER_TABLE_KEY_FORMAT)).toBe('""');
    });

    it('formats already-normalized vector result keys distinctly via formatNormalizedTableKey', () => {
      expect(formatNormalizedTableKey(undefined)).toBe(MISSING_VALUE);
      expect(formatNormalizedTableKey(null)).toBe(MISSING_VALUE);
      expect(formatNormalizedTableKey({ pk: { String: 'doc#1' }, sk: null })).toBe('doc#1');
      expect(
        formatNormalizedTableKey({ pk: { String: 'doc#1' }, sk: { Number: 2 } }),
      ).toBe('doc#1 · 2');
      expect(
        formatNormalizedTableKey({ pk: 0, sk: 0 }, USER_TABLE_KEY_FORMAT),
      ).toBe('0 / 0');
      expect(
        formatNormalizedTableKey({ pk: 'doc#1', sk: '' }, USER_TABLE_KEY_FORMAT),
      ).toBe('doc#1 / ""');
    });

    it('formats document item keys using declared schema names without guessing aliases', () => {
      const pkCustomSkSchema = {
        partition_key: { name: 'pk' },
        sort_key: { name: 'version' },
      };
      const customPkSkSchema = {
        partition_key: { name: 'tenant_id' },
        sort_key: { name: 'sk' },
      };
      const swappedSchema = {
        partition_key: { name: 'sk' },
        sort_key: { name: 'pk' },
      };
      const singleCustomSchema = {
        partition_key: { name: 'tenant_id' },
        sort_key: null,
      };

      expect(
        formatSchemaTableKey({ pk: 'doc#1', version: 'v1' }, pkCustomSkSchema, USER_TABLE_KEY_FORMAT),
      ).toBe('doc#1 / v1');
      expect(
        formatSchemaTableKey({ pk: 'doc#1', version: 'v2' }, pkCustomSkSchema, USER_TABLE_KEY_FORMAT),
      ).toBe('doc#1 / v2');

      expect(
        formatSchemaTableKey(
          { tenant_id: 'acme', sk: 'item#1' },
          customPkSkSchema,
          USER_TABLE_KEY_FORMAT,
        ),
      ).toBe('acme / item#1');
      expect(
        formatSchemaTableKey(
          { tenant_id: 'beta', sk: 'item#1' },
          customPkSkSchema,
          USER_TABLE_KEY_FORMAT,
        ),
      ).toBe('beta / item#1');

      expect(
        formatSchemaTableKey(
          { sk: 'part-a', pk: 'sort-1' },
          swappedSchema,
          USER_TABLE_KEY_FORMAT,
        ),
      ).toBe('part-a / sort-1');

      expect(
        formatSchemaTableKey(
          { tenant_id: 'acme', pk: 'decoy-pk', sk: 'decoy-sk' },
          singleCustomSchema,
          USER_TABLE_KEY_FORMAT,
        ),
      ).toBe('acme');

      // Missing declared attributes must never fall back to guessing pk/sk aliases.
      const decoyOnly = { pk: 'decoy-pk', sk: 'decoy-sk' };
      expect(extractNormalizedTableKey(decoyOnly, singleCustomSchema)).toBeNull();
      expect(formatSchemaTableKey(decoyOnly, singleCustomSchema)).toBe(MISSING_VALUE);
      expect(
        formatSchemaTableKey(decoyOnly, singleCustomSchema, USER_TABLE_KEY_FORMAT),
      ).toBe(JSON.stringify(decoyOnly));

      // Partial composite keys keep both declared slots unambiguous.
      expect(
        formatSchemaTableKey({ pk: 'doc#1' }, pkCustomSkSchema, USER_TABLE_KEY_FORMAT),
      ).toBe('doc#1 / -');
      expect(
        formatSchemaTableKey({ version: 'v2' }, pkCustomSkSchema, USER_TABLE_KEY_FORMAT),
      ).toBe('- / v2');

      // Inherited Object.prototype properties are ignored.
      const protoSchema = { partition_key: { name: 'toString' }, sort_key: null };
      expect(extractNormalizedTableKey({}, protoSchema)).toBeNull();
      expect(formatSchemaTableKey({}, protoSchema)).toBe(MISSING_VALUE);
    });

    it('canonicalizes document item extraction and formatting via tableUtils without altering key payloads', () => {
      const mixedPkCustomSk = {
        partition_key: { name: 'pk' },
        sort_key: { name: 'version' },
      };
      const mixedCustomPkSk = {
        partition_key: { name: 'tenant_id' },
        sort_key: { name: 'sk' },
      };

      const itemA = { pk: 'doc#1', version: 'v1', body: 'payload-a' };
      const itemB = { pk: 'doc#1', version: 'v2', body: 'payload-b' };
      expect(extractItemKey(itemA, mixedPkCustomSk)).toEqual({ pk: 'doc#1', version: 'v1' });
      expect(extractItemKey(itemB, mixedPkCustomSk)).toEqual({ pk: 'doc#1', version: 'v2' });
      expect(formatTableItemKey(itemA, mixedPkCustomSk)).toBe('doc#1 / v1');
      expect(formatTableItemKey(itemB, mixedPkCustomSk)).toBe('doc#1 / v2');

      const itemC = { tenant_id: 'acme', sk: 'row#1', extra: true };
      const itemD = { tenant_id: 'beta', sk: 'row#1', extra: false };
      expect(extractItemKey(itemC, mixedCustomPkSk)).toEqual({ tenant_id: 'acme', sk: 'row#1' });
      expect(extractItemKey(itemD, mixedCustomPkSk)).toEqual({ tenant_id: 'beta', sk: 'row#1' });
      expect(formatTableItemKey(itemC, mixedCustomPkSk)).toBe('acme / row#1');
      expect(formatTableItemKey(itemD, mixedCustomPkSk)).toBe('beta / row#1');
      expect(formatTableItemKey(null, mixedCustomPkSk)).toBe(MISSING_VALUE);
    });

    it('quotes ambiguous components without conflating them with missing slots', () => {
      const schema = {
        partition_key: { name: 'tenant_id' },
        sort_key: { name: 'record_id' },
      };
      const cases = [
        { item: { tenant_id: 'a / b', record_id: 'c' }, label: '"a / b" / c' },
        { item: { tenant_id: 'a', record_id: 'b / c' }, label: 'a / "b / c"' },
        { item: { tenant_id: 'a /', record_id: 'c' }, label: '"a /" / c' },
        { item: { tenant_id: 'a', record_id: '/ c' }, label: 'a / "/ c"' },
        { item: { tenant_id: '"a / b"', record_id: 'c' }, label: String.raw`"\"a / b\"" / c` },
        { item: { tenant_id: 'a', record_id: '' }, label: 'a / ""' },
        { item: { tenant_id: 'a', record_id: '-' }, label: 'a / "-"' },
        { item: { tenant_id: 'a' }, label: 'a / -' },
        { item: { tenant_id: '', record_id: 'c' }, label: '"" / c' },
        { item: { tenant_id: '-', record_id: 'c' }, label: '"-" / c' },
        { item: { record_id: 'c' }, label: '- / c' },
        { item: { tenant_id: '', record_id: '' }, label: '"" / ""' },
      ];
      const labels = cases.map(({ item, label }) => {
        const actual = formatTableItemKey(item, schema);
        expect(actual).toBe(label);
        expect(formatSchemaTableKey(item, schema, USER_TABLE_KEY_FORMAT)).toBe(label);
        return actual;
      });
      expect(new Set(labels).size).toBe(cases.length);

      // Typed scalar wrappers and the default separator use the same component encoding.
      expect(formatNormalizedTableKey({ pk: { S: '' }, sk: { String: '-' } })).toBe('"" · "-"');
      expect(formatTableKey({ pk: 'a · b', sk: 'c' })).toBe('"a · b" · c');
      const singleSchema = { partition_key: schema.partition_key };
      expect(formatSchemaTableKey({ tenant_id: '' }, singleSchema)).toBe('""');
      expect(formatSchemaTableKey({ tenant_id: '-' }, singleSchema)).toBe('"-"');
      expect(formatSchemaTableKey({}, singleSchema)).toBe(MISSING_VALUE);
    });

    it.each([
      { pkName: '__proto__', skName: 'constructor' },
      { pkName: 'toString', skName: '__proto__' },
    ])('preserves own data properties for $pkName and $skName', ({ pkName, skName }) => {
      const schema = {
        partition_key: { name: pkName },
        sort_key: { name: skName },
      };
      const item = { [pkName]: { S: 'part' }, [skName]: 'sort', body: 'payload' };
      const key = extractItemKey(item, schema);

      expect(Object.getPrototypeOf(key)).toBe(Object.prototype);
      expect(Object.keys(key)).toEqual([pkName, skName]);
      for (const name of [pkName, skName]) {
        expect(Object.getOwnPropertyDescriptor(key, name)).toEqual({
          value: item[name],
          writable: true,
          enumerable: true,
          configurable: true,
        });
      }
      expect(JSON.stringify(key)).toBe(
        JSON.stringify({ [pkName]: item[pkName], [skName]: item[skName] }),
      );
      expect(formatTableItemKey(item, schema)).toBe('part / sort');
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
      expect(statusTone('ready')).toBe('success');
      expect(statusTone('fenced')).toBe('danger');
      expect(statusTone('degraded')).toBe('warn');
      expect(statusTone(null)).toBe('idle');
    });

    it('handles number() and latency() precision and non-finite edge cases', () => {
      expect(number(null)).toBe(MISSING_VALUE);
      expect(number(undefined)).toBe(MISSING_VALUE);
      expect(number(Number.NaN)).toBe(MISSING_VALUE);
      expect(number(Number.POSITIVE_INFINITY)).toBe(MISSING_VALUE);
      expect(number(12345.678, 2)).toBe('12,345.68');
      expect(number(0, 1)).toBe('0.0');

      expect(latency(null)).toBe(MISSING_VALUE);
      expect(latency(Number.NaN)).toBe(MISSING_VALUE);
      expect(latency(0.456)).toBe('0.46');
      expect(latency(9.99)).toBe('9.99');
      expect(latency(10)).toBe('10.0');
      expect(latency(125.67)).toBe('125.7');
    });

    it('scales bytes() across binary and decimal units up to PiB/PB', () => {
      expect(bytes(0)).toEqual({ value: '0', unit: 'B' });
      expect(bytes(512)).toEqual({ value: '512', unit: 'B' });
      expect(bytes(1536)).toEqual({ value: '1.50', unit: 'KiB' });
      expect(bytes(10 * 1024)).toEqual({ value: '10.0', unit: 'KiB' });
      expect(bytes(120 * 1024)).toEqual({ value: '120', unit: 'KiB' });
      expect(bytes(1024 ** 5)).toEqual({ value: '1.0', unit: 'PiB' });
      expect(bytes(1000 ** 5, true)).toEqual({ value: '1.0', unit: 'PB' });
      expect(bytes(Number.NaN)).toEqual({ value: MISSING_VALUE, unit: '' });
      expect(bytes(null)).toEqual({ value: MISSING_VALUE, unit: '' });
      expect(byteText(undefined)).toBe(MISSING_VALUE);
    });

    it('formats duration() boundaries across seconds, minutes, hours, and days', () => {
      expect(duration(0)).toBe('0s');
      expect(duration(59.9)).toBe('59s');
      expect(duration(60)).toBe('1m');
      expect(duration(3599)).toBe('59m');
      expect(duration(3600)).toBe('1h 0m');
      expect(duration(86399)).toBe('23h 59m');
      expect(duration(86400)).toBe('1d 0h');
      expect(duration(90000)).toBe('1d 1h');
    });

    it('handles compact(), percent(), timeLabel(), and usage formatter boundaries', () => {
      expect(compact(null)).toBe(MISSING_VALUE);
      expect(compact(Number.NaN)).toBe(MISSING_VALUE);
      expect(compact(0)).toBe('0');
      expect(compact(999)).toBe('999');
      expect(compact(1000)).toBe('1.0k');
      expect(compact(9999)).toBe('10.0k');
      expect(compact(10000)).toBe('10k');
      expect(compact(1_000_000)).toBe('1.0m');

      expect(percent(-5, 100)).toBe(0);
      expect(percent(null, 100)).toBe(0);
      expect(percent(10, -5)).toBe(0);
      expect(percent(10, Number.POSITIVE_INFINITY)).toBe(0);

      expect(formatUsageBytes(-1)).toBe(MISSING_VALUE);
      expect(formatUsageBytes(null)).toBe(MISSING_VALUE);
      expect(formatUsageBytes(null, true)).toBe(MISSING_VALUE);
      expect(formatUsageBytes(0, true)).toBe('>= 0 B');
      expect(formatUsageBytes(1024, false)).toBe('1.0 KiB');
      expect(formatUsageCount(-1)).toBe(MISSING_VALUE);
      expect(formatUsageCount(null, true)).toBe(MISSING_VALUE);
      expect(formatUsageCount(undefined)).toBe(MISSING_VALUE);
      expect(formatUsageCount(undefined, true)).toBe(MISSING_VALUE);
      expect(formatUsageCount(0, false)).toBe('0');
      expect(formatUsageCount(0, true)).toBe('>= 0');
      expect(formatUsageCount(42, false)).toBe('42');

      expect(timeLabel(1_700_000_000_000)).toMatch(/^\d{2}:\d{2}$/);
    });

    it('maps all statusLabel() and statusTone() categories including fallbacks', () => {
      expect(statusLabel(null)).toBe('Unknown');
      expect(statusLabel('')).toBe('Unknown');
      expect(statusLabel('sub_quorum_fail_closed')).toBe('Sub-quorum fail-closed');
      expect(statusLabel('custom_phase')).toBe('custom_phase');

      for (const state of ['failed', 'unreachable', 'pin_expired', 'tampered', 'error']) {
        expect(statusTone(state)).toBe('danger');
      }
      for (const state of ['draining', 'cordoned', 'maintenance', 'pin_warning', 'pending']) {
        expect(statusTone(state)).toBe('warn');
      }
      for (const state of ['unavailable', 'disabled', 'not_supported', 'manual', 'unknown']) {
        expect(statusTone(state)).toBe('idle');
      }
      for (const state of ['active', 'online', 'verified', 'ok']) {
        expect(statusTone(state)).toBe('success');
      }
      expect(statusTone('running')).toBe('neutral');
      expect(statusTone('custom_phase')).toBe('neutral');
    });
  });
});

describe('lib/i18n translation interpolation', () => {
  it('preserves literal replacement patterns, braces, and Unicode in object destinations', () => {
    const dest = "bucket/$$/$&/$`/$'/$1/$<name>/{dest}/{other}/한글";

    expect(t('buckets.copied', { dest }, 'en')).toBe(`Copied to ${dest}.`);
    expect(t('buckets.copied', { dest }, 'ko')).toBe(`${dest}(으)로 복사했습니다.`);
  });

  it('interpolates independent placeholders only from the original template in either parameter order', () => {
    const from = 'old/{to}';
    const to = 'new/{from}';

    for (const params of [
      { from, to },
      { to, from },
    ]) {
      expect(t('files.renamed', params, 'en')).toBe(`Renamed ${from} to ${to}.`);
      expect(t('files.renamed', params, 'ko')).toBe(`${from}의 이름을 ${to}(으)로 바꿨습니다.`);
    }
  });

  it('handles repeated, missing, empty, numeric, unused, and inherited parameters', () => {
    const template = '{name} / {name} / {count} / {empty} / {missing} / {toString}';
    const params = { name: '$& {count}', count: 0, empty: '', unused: 'ignored' };

    expect(t(template, params, 'en')).toBe(
      '$& {count} / $& {count} / 0 /  / {missing} / {toString}',
    );
    expect(t(template, undefined, 'en')).toBe(template);
    expect(t('missing.translation.key', template, 'ko')).toBe(template);
  });

  it('maintains dictionary key and placeholder parity between locales', () => {
    const signatures = (dict: Record<string, string>) =>
      Object.fromEntries(
        Object.entries(dict).map(([key, value]) => [
          key,
          [...new Set(value.match(/\{[^{}]+\}/g) ?? [])].sort(),
        ]),
      );

    expect(signatures(DICT.ko)).toEqual(signatures(DICT.en));
  });
});
