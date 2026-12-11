type FolderNameValidation =
  { kind: 'empty' } | { kind: 'invalid' } | { kind: 'valid'; name: string };

/** Browser form validation only; storage-specific path validation remains with the backend. */
export function validateBrowserFolderName(value: string): FolderNameValidation {
  const trimmed = value.trim();
  if (!trimmed) return { kind: 'empty' };

  const name = trimmed.replace(/^\/+|\/+$/g, '');
  if (!name || name.includes('/')) return { kind: 'invalid' };
  return { kind: 'valid', name };
}
