import type * as React from 'react';

export interface StyleSingletonProps {
  styles: string;
  dynamic?: boolean;
}

/**
 * CSP-safe no-op drop-in for `react-style-singleton`.
 *
 * Under `style-src 'self'`, runtime `<style>` tag injection is blocked.
 * Scroll-lock styling (`body[data-scroll-locked] { overflow: hidden; }`)
 * is provided statically by `src/styles/globals.css` in `console.css`.
 * Each `styleSingleton()` call returns a distinct component reference so
 * `react-remove-scroll` lock-stack identity checks remain intact.
 */
export function styleSingleton(): React.FC<StyleSingletonProps> {
  const NoopStyleSheet: React.FC<StyleSingletonProps> = () => null;
  return NoopStyleSheet;
}

export function stylesheetSingleton(): {
  add: (style: string) => void;
  remove: () => void;
} {
  return {
    add: () => {},
    remove: () => {},
  };
}

export function styleHookSingleton(): (styles: string, isDynamic?: boolean) => void {
  return () => {};
}
