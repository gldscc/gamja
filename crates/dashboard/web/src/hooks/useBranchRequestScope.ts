import * as React from 'react';
import { parseAsOfMs } from '@/components/shared/BranchTimeTravelBar';
import type { BranchRequestOptions } from '@/lib/types';

/** Undefined is intentional latest on main; null is invalid and must never reach an API. */
export type ValidatedBranchOptions = BranchRequestOptions | undefined | null;

interface BranchRequestScope {
  key: string;
  options: ValidatedBranchOptions;
  /** Reject stale callbacks as well as invalid input before they start a request. */
  optionsForDispatch: () => ValidatedBranchOptions;
}

/**
 * Bind requests and delayed reloads to one committed browser selection.
 * useLatestRequest still owns response ordering within that selection.
 */
export function useBranchRequestScope(
  target: string | null,
  branch: string,
  asOfInput: string,
  prefix = '',
): BranchRequestScope {
  const current = React.useRef<BranchRequestScope | null>(null);
  const scope = React.useMemo<BranchRequestScope>(() => {
    const parsed = parseAsOfMs(asOfInput);
    const hasBranch = Boolean(branch && branch !== 'main');
    const options: ValidatedBranchOptions = parsed.kind === 'invalid'
      ? null
      : hasBranch || parsed.kind === 'valid'
        ? {
            ...(hasBranch ? { branchName: branch } : {}),
            ...(parsed.kind === 'valid' ? { asOfMs: parsed.value } : {}),
          }
        : undefined;
    const selection: BranchRequestScope = {
      key: JSON.stringify([target, branch, asOfInput, prefix]),
      options,
      optionsForDispatch: () => (current.current === selection ? options : null),
    };
    return selection;
  }, [target, branch, asOfInput, prefix]);

  React.useLayoutEffect(() => {
    current.current = scope;
    return () => {
      current.current = null;
    };
  }, [scope]);

  return scope;
}
