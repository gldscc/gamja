import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC_ROOT = resolve(__dirname, '..');
const RUST_HEADERS_SSOT_PATH = resolve(SRC_ROOT, '../../../contracts/src/headers.rs');

function parseCanonicalRustGamjaHeaders(headersSource: string): Set<string> {
  const headers = new Set<string>();
  const re = /pub\s+const\s+[A-Z0-9_]+\s*:\s*&str\s*=\s*"(x-gamja-[a-z0-9-]+)"\s*;/g;
  for (const match of headersSource.matchAll(re)) {
    if (match[1]) {
      headers.add(match[1]);
    }
  }
  return headers;
}

function findGamjaHeaderLiterals(source: string): Array<{ line: number; header: string }> {
  const cleaned = stripCommentsPreservingLines(source);
  const hits: Array<{ line: number; header: string }> = [];
  const re = /(['"`])(x-gamja-[^'"`\n\r]*)\1/gi;
  for (const match of cleaned.matchAll(re)) {
    const idx = match.index ?? 0;
    const line = cleaned.slice(0, idx).split('\n').length;
    if (match[2]) {
      hits.push({ line, header: match[2] });
    }
  }
  return hits;
}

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

function findRawLineMatches(source: string, pattern: RegExp): Array<{ line: number; text: string }> {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  const hits: Array<{ line: number; text: string }> = [];
  for (const match of source.matchAll(new RegExp(pattern.source, flags))) {
    const line = source.slice(0, match.index ?? 0).split('\n').length;
    hits.push({ line, text: (source.split('\n')[line - 1] ?? '').trim() });
  }
  return hits;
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
// Design tokens live only in styles/globals.css `@theme`; TS/TSX must use token utilities.
const RAW_HEX_COLOR_RE = /#[0-9a-fA-F]{3,8}\b/;
const ARBITRARY_PX_TEXT_SIZE_RE = /\btext-\[\d+(?:\.\d+)?px\]/;
// Load failures must stay values (`settle`) or reach an inline state, never be discarded.
const SWALLOWED_CATCH_CALLBACK_RE =
  /\.catch\s*\(\s*(?:\(\s*(?:_\w*)?\s*\)|_\w*)\s*=>\s*(?:null|undefined|\[\s*\]|\{\s*\})\s*\)/;
// Matched against the raw source: a catch block that only holds a comment documents an
// intentional ignore and passes; a bare or `return null` block does not.
const SILENT_CATCH_BLOCK_RE =
  /\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?:return(?:\s+(?:null|undefined|\[\s*\]))?\s*;?\s*)?\}/;
// The bottom-right corner belongs to the notification stack; other floating widgets report
// their footprint via `useDockFootprint` instead of adding their own fixed bottom overlay.
const FIXED_BOTTOM_OVERLAY_RE = /\bfixed\b[^'"`\n]*\bbottom-|\bbottom-[^'"`\n]*\bfixed\b/;
// Monospace goes through the semantic `font-code` utility (IDs, keys, paths, hashes, code);
// numbers use the sans face with `tabular-nums`.
const RAW_MONO_FONT_RE = /\bfont-mono(?:-gamja)?\b/;
// Buttons own their icon and busy state: `icon={Icon}` and `loading`, never a hand-placed
// child icon or a swapped "Saving..." label; icon-only actions go through `IconButton`,
// which always carries a tooltip and an accessible name.
const BUSY_LABEL_RE = /['"`][A-Z][a-z]+ing\.\.\.['"`]/;
const ICON_SIZE_BUTTON_RE = /<Button\b[^<]*?\bsize="icon/;
const CHILD_ICON_BUTTON_RE = /<Button\b[^<]*?>\s*<[A-Z]\w*\s+className="(?:h-|size-)/;
// Empty and loading table bodies render through `TableEmptyRow` / `TableStateRow`, so every
// table shows the same EmptyState instead of a hand-rolled centered cell.
const AD_HOC_EMPTY_ROW_RE = /<TableCell\b[^<>]*?\bcolSpan=\{[^}]*\}[^<>]*?\btext-center\b/;
const EMPTY_ROW_OWNERS = ['components/shared/TableEmptyRow.tsx', 'components/shared/state/'];
const BOTTOM_DOCK_OWNERS = ['components/shared/notifications/', 'components/pilot/'];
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

  it('forbids swallowing load failures with `.catch(() => null)` or a silent `catch {}`', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      const source = readFileSync(file, 'utf8');
      const hits = [
        ...findLineMatches(source, SWALLOWED_CATCH_CALLBACK_RE),
        ...findRawLineMatches(source, SILENT_CATCH_BLOCK_RE),
      ];
      for (const hit of hits) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('forbids raw hex colors outside the `@theme` design tokens in styles/globals.css', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, RAW_HEX_COLOR_RE)) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('forbids arbitrary `text-[Npx]` sizes outside the `@theme` type scale', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, ARBITRARY_PX_TEXT_SIZE_RE)) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('routes monospace through the semantic `font-code` utility', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, RAW_MONO_FONT_RE)) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('routes button icons, busy states, and icon-only actions through the Button primitives', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      if (!rel.endsWith('.tsx') || rel.startsWith('components/ui/')) continue;
      const source = readFileSync(file, 'utf8');
      for (const re of [BUSY_LABEL_RE, ICON_SIZE_BUTTON_RE, CHILD_ICON_BUTTON_RE]) {
        for (const hit of findLineMatches(source, re)) {
          violations.push(`${rel}:${hit.line}: ${hit.text}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it('renders empty table bodies through TableEmptyRow / TableStateRow', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      if (!rel.endsWith('.tsx') || EMPTY_ROW_OWNERS.some((owner) => rel.startsWith(owner))) continue;
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, AD_HOC_EMPTY_ROW_RE)) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('keeps fixed bottom overlays inside the notification dock owners', () => {
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      if (BOTTOM_DOCK_OWNERS.some((owner) => rel.startsWith(owner))) continue;
      const source = readFileSync(file, 'utf8');
      for (const hit of findLineMatches(source, FIXED_BOTTOM_OVERLAY_RE)) {
        violations.push(`${rel}:${hit.line}: ${hit.text}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('enforces Web <-> Rust x-gamja-* header parity with crates/contracts/src/headers.rs', () => {
    const rustHeadersSrc = readFileSync(RUST_HEADERS_SSOT_PATH, 'utf8');
    const canonicalHeaders = parseCanonicalRustGamjaHeaders(rustHeadersSrc);
    expect(canonicalHeaders.size).toBeGreaterThanOrEqual(5);
    expect(canonicalHeaders.has('x-gamja-branch')).toBe(true);
    expect(canonicalHeaders.has('x-gamja-as-of')).toBe(true);

    let totalFound = 0;
    const violations: string[] = [];
    for (const file of productionFiles) {
      const rel = toPosixRelative(file);
      const source = readFileSync(file, 'utf8');
      for (const hit of findGamjaHeaderLiterals(source)) {
        totalFound += 1;
        if (!canonicalHeaders.has(hit.header)) {
          violations.push(
            `${rel}:${hit.line}: unknown frontend header '${hit.header}' (not in crates/contracts/src/headers.rs)`,
          );
        }
      }
    }
    expect(totalFound).toBeGreaterThan(0);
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

    expect(
      findLineMatches(
        "const a = 'bg-[#161616]';\nconst b = { fill: '#fff' };\n<rect fill=\"#0f766e80\" />",
        RAW_HEX_COLOR_RE,
      ),
    ).toHaveLength(3);
    expect(
      findLineMatches("// #161616\nconst a = 'bg-ink text-2xs';", RAW_HEX_COLOR_RE),
    ).toHaveLength(0);
    expect(
      findLineMatches("const a = 'text-[11px]';\nconst b = 'text-[10.5px] w-[248px]';", ARBITRARY_PX_TEXT_SIZE_RE),
    ).toHaveLength(2);
    expect(findLineMatches("const a = 'w-[248px] text-2xs';", ARBITRARY_PX_TEXT_SIZE_RE)).toHaveLength(0);
    expect(
      findLineMatches("const a = 'font-mono text-xs';\nconst b = 'font-mono-gamja';", RAW_MONO_FONT_RE),
    ).toHaveLength(2);
    expect(findLineMatches("const a = 'font-code tabular-nums';", RAW_MONO_FONT_RE)).toHaveLength(0);
    expect(findLineMatches("{busy ? 'Saving...' : 'Save'}", BUSY_LABEL_RE)).toHaveLength(1);
    expect(findLineMatches('<Button loading={busy}>Save</Button>', BUSY_LABEL_RE)).toHaveLength(0);
    expect(
      findLineMatches('<Button\n  variant="ghost"\n  size="icon"\n  onClick={() => go()}\n/>', ICON_SIZE_BUTTON_RE),
    ).toHaveLength(1);
    expect(findLineMatches('<IconButton icon={Trash2} label="Delete" />', ICON_SIZE_BUTTON_RE)).toHaveLength(0);
    expect(
      findLineMatches('<Button onClick={() => go()}>\n  <Plus className="h-3.5 w-3.5" />\n  New\n</Button>', CHILD_ICON_BUTTON_RE),
    ).toHaveLength(1);
    expect(findLineMatches('<Button icon={Plus}>New</Button>', CHILD_ICON_BUTTON_RE)).toHaveLength(0);
    expect(
      findLineMatches('<TableCell\n  colSpan={4}\n  className="py-8 text-center text-xs text-muted"\n>', AD_HOC_EMPTY_ROW_RE),
    ).toHaveLength(1);
    expect(findLineMatches('<TableCell colSpan={4}>', AD_HOC_EMPTY_ROW_RE)).toHaveLength(0);

    expect(
      findLineMatches(
        'a().catch(() => null);\nb().catch(() => []);\nc().catch((_e) => undefined);\nd().catch(() => {});',
        SWALLOWED_CATCH_CALLBACK_RE,
      ),
    ).toHaveLength(4);
    expect(
      findLineMatches('a().catch((err) => setError(err));\nawait settle(b());', SWALLOWED_CATCH_CALLBACK_RE),
    ).toHaveLength(0);
    expect(
      findRawLineMatches(
        'try { a(); } catch {}\ntry { b(); } catch (e) {\n}\ntry { c(); } catch { return null; }',
        SILENT_CATCH_BLOCK_RE,
      ),
    ).toHaveLength(3);
    expect(
      findRawLineMatches(
        'try { a(); } catch {\n  // Storage unavailable.\n}\ntry { b(); } catch (e) { setError(e); }',
        SILENT_CATCH_BLOCK_RE,
      ),
    ).toHaveLength(0);

    expect(
      findLineMatches(
        "const a = 'fixed right-4 bottom-4 z-40';\nconst b = 'bottom-3 fixed';",
        FIXED_BOTTOM_OVERLAY_RE,
      ),
    ).toHaveLength(2);
    expect(
      findLineMatches("const a = 'fixed inset-0';\nconst b = 'absolute bottom-0';", FIXED_BOTTOM_OVERLAY_RE),
    ).toHaveLength(0);

    const parsedHeaders = parseCanonicalRustGamjaHeaders(
      'pub const BRANCH: &str = "x-gamja-branch";\npub const AS_OF: &str = "x-gamja-as-of";\n',
    );
    expect([...parsedHeaders].sort()).toEqual(['x-gamja-as-of', 'x-gamja-branch']);
    const headerHits = findGamjaHeaderLiterals(
      "// 'x-gamja-comment-only'\n/* \"x-gamja-block\" */\nconst a = 'x-gamja-branch';\nconst b = \"x-gamja-as-of-ms\";\n",
    );
    expect(headerHits).toEqual([
      { line: 3, header: 'x-gamja-branch' },
      { line: 4, header: 'x-gamja-as-of-ms' },
    ]);
  });
});
