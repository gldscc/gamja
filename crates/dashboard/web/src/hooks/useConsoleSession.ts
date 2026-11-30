import * as React from 'react';
import { ApiError, getAuthStatus, getSession, logout } from '@/lib/api';
import { getLocale, setLocale as persistLocale } from '@/lib/i18n';
import { isAbortError } from '@/lib/polling';
import type { AuthStatus, Locale, Session } from '@/lib/types';

export type ConsolePhase = 'booting' | 'login' | 'ready' | 'offline';

interface RequestGuard {
  seq: number;
  controller: AbortController | null;
}

function abortGuard(guard: RequestGuard) {
  guard.seq += 1;
  guard.controller?.abort();
  guard.controller = null;
}

export interface UseConsoleSessionOptions {
  onSessionReady: (session: Session) => void;
  onBeforeSignOut?: () => void;
  onAfterSignOut?: () => void;
}

export function useConsoleSession({
  onSessionReady,
  onBeforeSignOut,
  onAfterSignOut,
}: UseConsoleSessionOptions) {
  const [phase, setPhase] = React.useState<ConsolePhase>('booting');
  const [session, setSession] = React.useState<Session | null>(null);
  const [authStatus, setAuthStatus] = React.useState<AuthStatus | null>(null);
  const [locale, setLocaleState] = React.useState<Locale>(() => getLocale());
  const [loginError, setLoginError] = React.useState('');

  const bootGuardRef = React.useRef<RequestGuard>({ seq: 0, controller: null });
  const authStatusGuardRef = React.useRef<RequestGuard>({ seq: 0, controller: null });

  const callbacksRef = React.useRef({
    onSessionReady,
    onBeforeSignOut,
    onAfterSignOut,
  });
  callbacksRef.current = { onSessionReady, onBeforeSignOut, onAfterSignOut };

  const loadAuthStatusGuarded = React.useCallback(() => {
    authStatusGuardRef.current.controller?.abort();
    const controller = new AbortController();
    const seq = ++authStatusGuardRef.current.seq;
    authStatusGuardRef.current.controller = controller;
    getAuthStatus({ signal: controller.signal })
      .then((status) => {
        if (seq === authStatusGuardRef.current.seq && !controller.signal.aborted) {
          setAuthStatus(status);
        }
      })
      .catch((err) => {
        if (
          seq === authStatusGuardRef.current.seq &&
          !controller.signal.aborted &&
          !isAbortError(err)
        ) {
          setAuthStatus(null);
        }
      });
  }, []);

  const handleLocaleChange = React.useCallback((next: Locale) => {
    const resolved = persistLocale(next);
    setLocaleState(resolved);
  }, []);

  const enterSession = React.useCallback(
    (nextSession: Session) => {
      setSession(nextSession);
      callbacksRef.current.onSessionReady(nextSession);
      setPhase('ready');
      loadAuthStatusGuarded();
    },
    [loadAuthStatusGuarded],
  );

  const boot = React.useCallback(async () => {
    bootGuardRef.current.controller?.abort();
    const controller = new AbortController();
    const seq = ++bootGuardRef.current.seq;
    bootGuardRef.current.controller = controller;
    const isCurrent = () => seq === bootGuardRef.current.seq && !controller.signal.aborted;

    setPhase('booting');
    setLoginError('');
    try {
      const sess = await getSession({ signal: controller.signal });
      if (!isCurrent()) return;
      enterSession(sess);
    } catch (err) {
      if (!isCurrent() || isAbortError(err)) return;
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        try {
          const status = await getAuthStatus({ signal: controller.signal });
          if (!isCurrent()) return;
          setAuthStatus(status);
          setPhase('login');
        } catch (authErr) {
          if (!isCurrent() || isAbortError(authErr)) return;
          setPhase('offline');
        }
      } else {
        setPhase('offline');
      }
    }
  }, [enterSession]);

  React.useEffect(() => {
    void boot();
    return () => {
      abortGuard(bootGuardRef.current);
      abortGuard(authStatusGuardRef.current);
    };
  }, [boot]);

  const handleSignOut = React.useCallback(async () => {
    if (!session) return;
    abortGuard(bootGuardRef.current);
    callbacksRef.current.onBeforeSignOut?.();

    try {
      await logout(session.csrf_token);
    } catch {
      // Proceed to login view even if session already expired.
    }
    setSession(null);
    callbacksRef.current.onAfterSignOut?.();
    setPhase('login');
    loadAuthStatusGuarded();
  }, [loadAuthStatusGuarded, session]);

  const handleSessionExpired = React.useCallback(() => {
    setSession(null);
    setLoginError('Session expired or access denied.');
    setPhase('login');
  }, []);

  return {
    phase,
    session,
    authStatus,
    locale,
    loginError,
    boot,
    enterSession,
    handleLocaleChange,
    handleSignOut,
    handleSessionExpired,
  };
}
