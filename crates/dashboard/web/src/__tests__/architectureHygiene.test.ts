import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC_ROOT = resolve(__dirname, '..');

function collectProductionTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === '__tests__' || entry.name === 'node_modules') {
        continue;
      }
      results.push(...collectProductionTsFiles(fullPath));
      continue;
    }
    if (!entry.isFile()) {
      continue;
    }
    if (!/\.(ts|tsx)$/.test(entry.name)) {
      continue;
    }
    if (/\.test\.(ts|tsx)$/.test(entry.name) || entry.name.endsWith('.d.ts')) {
      continue;
    }
    results.push(fullPath);
  }
  return results.sort();
}

function toPosixRelative(filePath: string): string {
  return relative(SRC_ROOT, filePath).replace(/\\/g, '/');
}

/**
 * Strip single-line and block comments while preserving line breaks so reported
 * line numbers remain exact and comments do not trigger false positives.
 */
function stripCommentsPreservingLines(source: string): string {
  let out = '';
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;

  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];

    if (inSingle) {
      out += ch;
      if (ch === '\\' && i + 1 < source.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '\\' && i + 1 < source.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }
    if (inTemplate) {
      out += ch;
      if (ch === '\\' && i + 1 < source.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '`') inTemplate = false;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < source.length && source[i] !== '\n') {
        i += 1;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') {
          out += '\n';
        }
        i += 1;
      }
      i += 2;
      continue;
    }

    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '`') inTemplate = true;

    out += ch;
    i += 1;
  }
  return out;
}

function findLineMatches(source: string, pattern: RegExp): Array<{ line: number; text: string }> {
  const cleaned = stripCommentsPreservingLines(source);
  const violations: Array<{ line: number; text: string }> = [];
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  const globalRe = new RegExp(pattern.source, flags);

  for (const match of cleaned.matchAll(globalRe)) {
    const idx = match.index ?? 0;
    const line = cleaned.slice(0, idx).split('\n').length;
    const lineText = (source.split('\n')[line - 1] ?? '').trim();
    violations.push({ line, text: lineText });
  }
  return violations;
}

const ANY_USAGE_RE = /(?::\s*any\b|\bas\s+any\b)/;
const DIRECT_FETCH_RE = /(?<![.\w$])fetch\s*\(/;
const DIRECT_CLIPBOARD_RE = /\bnavigator\s*\.\s*clipboard\b/;
const UNGUARDED_THEN_SET_RE =
  /\.then\s*\(\s*(?:set[A-Z]\w*|\(\s*[A-Za-z_$][\w$]*\s*\)\s*=>\s*set[A-Z]\w*\s*\()/;

describe('Frontend Architecture Hygiene Guard', () => {
  const productionFiles = collectProductionTsFiles(SRC_ROOT);

  it('scans a non-empty set of production TypeScript files', () => {
    expect(productionFiles.length).toBeGreaterThan(20);
  });

  it('forbids `: any` and `as any` in production TypeScript', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, ANY_USAGE_RE)) {
        violations.push(`${toPosixRelative(file)}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('forbids direct `fetch(` calls outside the centralized API client (`src/lib/api`)', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      if (rel.startsWith('lib/api/')) {
        continue;
      }
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, DIRECT_FETCH_RE)) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('forbids direct `navigator.clipboard` calls outside `src/hooks/useCopyToClipboard.ts`', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      if (rel === 'hooks/useCopyToClipboard.ts') {
        continue;
      }
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, DIRECT_CLIPBOARD_RE)) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('forbids unguarded `.then(set...)` calls bypassing `useLatestRequest`', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, UNGUARDED_THEN_SET_RE)) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('detectors catch synthetic violations and ignore comments', () => {
    expect(findLineMatches('const x: any = 1;\nconst y = x as any;', ANY_USAGE_RE)).toHaveLength(
      2,
    );
    expect(findLineMatches('// const x: any = 1;\n/* as any */', ANY_USAGE_RE)).toHaveLength(0);

    expect(findLineMatches('void fetch("/api/test");', DIRECT_FETCH_RE)).toHaveLength(1);
    expect(findLineMatches('void client.fetch("/api/test");', DIRECT_FETCH_RE)).toHaveLength(0);

    expect(
      findLineMatches('await navigator.clipboard.writeText("x");', DIRECT_CLIPBOARD_RE),
    ).toHaveLength(1);

    expect(
      findLineMatches('loadData().then(setItems);\nloadData().then((v) => setCount(v));', UNGUARDED_THEN_SET_RE),
    ).toHaveLength(2);
    expect(
      findLineMatches(
        'loadData().then((v) => { if (!active) return; setItems(v); });',
        UNGUARDED_THEN_SET_RE,
      ),
    ).toHaveLength(0);
  });
});
