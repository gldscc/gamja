import type { Locale } from '../types';
import { en, type TranslationKey } from './en';
import { ko } from './ko';

export { en, ko };
export type { Locale, TranslationKey };
export type I18nKey = TranslationKey;

const STORAGE_KEY = 'gamja.locale';

export const DICT = {
  en,
  ko,
} as const satisfies Record<Locale, Record<TranslationKey, string>>;

function readInitialLocale(): Locale {
  try {
    const saved = typeof localStorage !== 'undefined' ? localStorage.getItem(STORAGE_KEY) : null;
    if (saved === 'ko' || saved === 'en') return saved;
  } catch {
    // Storage unavailable in restricted browser context.
  }
  return 'en';
}

let currentLocale: Locale = readInitialLocale();

/** Returns the active UI locale ('en' or 'ko'). */
export function getLocale(): Locale {
  return currentLocale;
}

/** Updates and persists the active UI locale and updates document.documentElement.lang. */
export function setLocale(next: Locale): Locale {
  currentLocale = next === 'ko' ? 'ko' : 'en';
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(STORAGE_KEY, currentLocale);
  } catch {
    // Ignore storage errors.
  }
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = currentLocale;
  }
  return currentLocale;
}

/** Translates a dictionary key with optional placeholder interpolation or fallback string. */
export function t(
  key: TranslationKey | string,
  paramsOrFallback?: Record<string, string | number> | string,
  locale: Locale = currentLocale,
): string {
  const dict: Record<string, string> = DICT[locale];
  const enDict: Record<string, string> = DICT.en;
  let value =
    dict[key] ??
    enDict[key] ??
    (typeof paramsOrFallback === 'string' ? paramsOrFallback : key);

  if (paramsOrFallback && typeof paramsOrFallback === 'object') {
    for (const [k, v] of Object.entries(paramsOrFallback)) {
      value = value.replaceAll(`{${k}}`, String(v));
    }
  }
  return value;
}
