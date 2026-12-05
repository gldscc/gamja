import * as React from 'react';
import { AlertCircle, ChevronDown, ExternalLink, Lock, LogIn } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, login } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AuthStatus, Locale, Session } from '@/lib/types';

export interface LoginViewProps {
  authStatus: AuthStatus | null;
  locale: Locale;
  onLocaleChange: (next: Locale) => void;
  onLoginSuccess: (session: Session) => void;
  initialError?: string;
}

export function LoginView({
  authStatus,
  locale,
  onLocaleChange,
  onLoginSuccess,
  initialError = '',
}: LoginViewProps) {
  const [password, setPassword] = React.useState('');
  const loginAction = useAsyncAction({
    initialError: initialError || null,
    mapError: (err) => {
      if (err instanceof ApiError) {
        if (err.status === 429) return t('login.err_rate_limited', undefined, locale);
        if (err.status === 0 || err.status >= 500) return t('login.err_unavailable', undefined, locale);
        return t('login.err_invalid', undefined, locale);
      }
      return t('login.err_unavailable', undefined, locale);
    },
  });
  const { setError: setLoginError } = loginAction;
  const busy = loginAction.loading;
  const error = loginAction.error;
  const [logoSrc, setLogoSrc] = React.useState('/console/assets/brand/logo.svg');
  const passwordInputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (initialError) setLoginError(initialError);
  }, [initialError, setLoginError]);

  const oidcEnabled = authStatus?.oidc_configured === true;
  const samlEnabled = authStatus?.saml_configured === true;
  const localEnabled =
    authStatus === null ||
    (authStatus.local_admin_initialized && !authStatus.local_admin_disabled);
  const ssoEnabled = oidcEnabled || samlEnabled;
  const anyEnabled = localEnabled || ssoEnabled;
  // With SSO configured the local admin form sits behind a disclosure link; without SSO it
  // is the only way in and renders directly.
  const [localExpanded, setLocalExpanded] = React.useState(false);
  const showLocalForm = localEnabled && (!ssoEnabled || localExpanded);

  React.useEffect(() => {
    if (localExpanded) passwordInputRef.current?.focus();
  }, [localExpanded]);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !password) return;
    const res = await loginAction.run(() => login(password));
    if (res.ok) {
      setPassword('');
      onLoginSuccess(res.value);
    } else if (!res.aborted) {
      setPassword('');
      passwordInputRef.current?.focus();
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-canvas px-4 py-8 text-ink">
      <div className="w-full max-w-sm space-y-6">
        <div className="flex items-center justify-between gap-3">
          <a href="/console/" aria-label="Gamja" className="inline-flex items-center">
            <img
              src={logoSrc}
              alt="Gamja"
              className="h-8 w-auto"
              onError={() => {
                if (logoSrc !== '/console/assets/brand/mark.svg') {
                  setLogoSrc('/console/assets/brand/mark.svg');
                }
              }}
            />
          </a>

          <Select
            tone="light"
            value={locale}
            onValueChange={(value) => onLocaleChange(value === 'ko' ? 'ko' : 'en')}
          >
            <SelectTrigger size="sm" aria-label={t('nav.language', undefined, locale)} className="w-[104px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent tone="light">
              <SelectItem value="en">English</SelectItem>
              <SelectItem value="ko">한국어</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <Card>
          <CardHeader>
            <CardTitle>{t('login.title', undefined, locale)}</CardTitle>
            <Lock className="h-4 w-4 text-muted" />
          </CardHeader>
          <CardContent className="space-y-4">
            {ssoEnabled && (
              <div className="space-y-2">
                {oidcEnabled && (
                  <a
                    href="/auth/oidc/start"
                    className="inline-flex h-9 w-full items-center justify-between rounded-lg border border-ink bg-ink px-3.5 text-xs font-medium text-on-ink transition-gamja hover:bg-ink-hover"
                  >
                    <span>{t('login.oidc', undefined, locale)}</span>
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                )}
                {samlEnabled && (
                  <a
                    href="/auth/saml/start"
                    className="inline-flex h-9 w-full items-center justify-between rounded-lg border border-line bg-surface px-3.5 text-xs font-medium text-ink transition-gamja hover:bg-soft"
                  >
                    <span>
                      {authStatus?.saml_label
                        ? t('login.sign_in_with', { provider: authStatus.saml_label }, locale)
                        : t('login.saml', undefined, locale)}
                    </span>
                    <ExternalLink className="h-3.5 w-3.5 text-muted" />
                  </a>
                )}
              </div>
            )}

            {localEnabled && ssoEnabled && (
              <button
                type="button"
                aria-expanded={localExpanded}
                aria-controls="login-local-form"
                onClick={() => setLocalExpanded((v) => !v)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted transition-gamja-fast hover:text-ink"
              >
                {t('login.local', undefined, locale)}
                <ChevronDown
                  className={`h-3.5 w-3.5 transition-gamja-fast ${localExpanded ? 'rotate-180' : ''}`}
                />
              </button>
            )}

            {showLocalForm && (
              <form id="login-local-form" onSubmit={handleSubmit} className="space-y-3">
                {/* The local account is always `admin`; password managers still need the pair. */}
                <input type="hidden" name="username" value="admin" autoComplete="username" />
                <p className="text-xs text-muted">{t('login.admin_account', undefined, locale)}</p>

                <div className="space-y-1.5">
                  <label
                    htmlFor="login-password"
                    className="block text-xs font-medium text-ink"
                  >
                    {t('login.password', undefined, locale)}
                  </label>
                  <Input
                    ref={passwordInputRef}
                    id="login-password"
                    name="password"
                    type="password"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    disabled={busy}
                  />
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  size="lg"
                  className="w-full"
                  disabled={!password}
                  loading={busy}
                  icon={LogIn}
                >
                  {t('login.submit', undefined, locale)}
                </Button>
              </form>
            )}

            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {!anyEnabled && (
              <div className="rounded-lg border border-line bg-canvas px-3 py-2.5 text-xs text-muted">
                {t('login.unavailable', undefined, locale)}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
