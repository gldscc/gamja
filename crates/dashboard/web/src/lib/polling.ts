export function isAbortError(err: unknown): boolean {
  if (typeof DOMException !== 'undefined' && err instanceof DOMException && err.name === 'AbortError') {
    return true;
  }
  return Boolean(
    err &&
      typeof err === 'object' &&
      'name' in err &&
      (err as { name?: unknown }).name === 'AbortError',
  );
}

export type PollingRunMode = 'single-flight' | 'supersede';

export interface PollingControllerOptions<T> {
  fetcher: (signal: AbortSignal) => Promise<T>;
  onSuccess: (data: T) => void;
  onError?: (err: unknown) => void;
}

export interface PollingController {
  run: (mode?: PollingRunMode) => Promise<boolean>;
  abort: () => void;
  dispose: () => void;
  isInFlight: () => boolean;
  getSequence: () => number;
}

/**
 * Coordinates periodic and manual refreshes with AbortController cancellation,
 * single-flight deduplication for timer ticks, and a monotonic sequence guard
 * so late out-of-order responses never overwrite newer state.
 */
export function createPollingController<T>(
  options: PollingControllerOptions<T>,
): PollingController {
  let seq = 0;
  let disposed = false;
  let inFlightController: AbortController | null = null;

  const abort = () => {
    seq += 1;
    if (inFlightController) {
      inFlightController.abort();
      inFlightController = null;
    }
  };

  const dispose = () => {
    disposed = true;
    abort();
  };

  const run = async (mode: PollingRunMode = 'single-flight'): Promise<boolean> => {
    if (disposed) return false;
    if (mode === 'single-flight' && inFlightController !== null) {
      return false;
    }
    if (mode === 'supersede' && inFlightController !== null) {
      inFlightController.abort();
      inFlightController = null;
    }

    const mySeq = ++seq;
    const controller = new AbortController();
    inFlightController = controller;

    try {
      const data = await options.fetcher(controller.signal);
      if (disposed || controller.signal.aborted || mySeq !== seq) {
        return false;
      }
      options.onSuccess(data);
      return true;
    } catch (err) {
      // Only an already-aborted signal or retired request denotes cancellation.
      // A current fetcher may reject with AbortError without being cancelled.
      const wasAborted = controller.signal.aborted;
      if (!wasAborted) {
        controller.abort();
      }
      if (disposed || wasAborted || mySeq !== seq) {
        return false;
      }
      options.onError?.(err);
      return false;
    } finally {
      if (inFlightController === controller) {
        inFlightController = null;
      }
    }
  };

  return {
    run,
    abort,
    dispose,
    isInFlight: () => inFlightController !== null,
    getSequence: () => seq,
  };
}

export interface PollingGroup {
  run: (mode?: PollingRunMode) => Promise<boolean[]>;
  abort: () => void;
  dispose: () => void;
  isInFlight: () => boolean;
}

/**
 * Coordinates independent polling controllers under shared refresh and
 * lifecycle controls so each source settles, deduplicates, and cancels
 * without head-of-line blocking or overlapping sibling requests.
 */
export function createPollingGroup(controllers: readonly PollingController[]): PollingGroup {
  return {
    run: (mode: PollingRunMode = 'single-flight') =>
      Promise.all(controllers.map((controller) => controller.run(mode))),
    abort: () => {
      for (const controller of controllers) {
        controller.abort();
      }
    },
    dispose: () => {
      for (const controller of controllers) {
        controller.dispose();
      }
    },
    isInFlight: () => controllers.some((controller) => controller.isInFlight()),
  };
}
