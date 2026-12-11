import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const PRODUCTION_FILES = Object.keys(
  import.meta.glob(
    [
      '../../../../**/*.{ts,tsx}',
      '!../../../../**/__tests__/**',
      '!../../../../**/*.test.{ts,tsx}',
      '!../../../../**/*.d.ts',
    ],
    { query: '?raw', import: 'default' },
  ),
);

describe('diagnostic overlay type ownership', () => {
  it.each(['UserSelectionState', 'UserInventoryData'])(
    'declares %s exactly once, in the user inventory hook',
    (name) => {
      const declaration = new RegExp(
        `\\b(?:interface\\s+${name}\\b|type\\s+${name}\\s*(?:=|<))`,
        'g',
      );
      const owners = PRODUCTION_FILES.flatMap((file) =>
        [...readFileSync(resolve(__dirname, file), 'utf8').matchAll(declaration)].map(() => file),
      );
      expect(owners).toEqual(['../../../../hooks/useUserInventory.ts']);
    },
  );

  it('keeps diagnostic overlay types independent of user inventory', () => {
    const source = readFileSync(resolve(__dirname, '../types.ts'), 'utf8');
    expect(source).not.toMatch(
      /\b(?:UserSelectionState|UserInventoryData|useUserInventory|ShareInfo|UserVolume)\b/,
    );
  });
});
