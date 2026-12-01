import * as React from 'react';
import { AlertCircle, ChevronRight, ExternalLink, Lock } from 'lucide-react';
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
        if (err.status === 429) return 'Too many attempts. Retry later.';
        if (err.status === 0 || err.status >= 500) return 'Authentication unavailable.';
        return 'Invalid credentials or access denied.';
      }
      return 'Authentication unavailable.';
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
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#fafafa] px-4 py-8 text-[#161616]">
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
            <SelectTrigger size="sm" aria-label="Language" className="w-[104px]">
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
            <Lock className="h-4 w-4 text-[#595959]" />
          </CardHeader>
          <CardContent className="space-y-4">
            {ssoEnabled && (
              <div className="space-y-2">
                {oidcEnabled && (
                  <a
                    href="/auth/oidc/start"
                    className="inline-flex h-9 w-full items-center justify-between rounded-lg border border-[#161616] bg-[#161616] px-3.5 text-xs font-medium text-[#fafafa] transition-gamja hover:bg-[#2c2c2c]"
                  >
                    <span>{t('login.oidc', undefined, locale)}</span>
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                )}
                {samlEnabled && (
                  <a
                    href="/auth/saml/start"
                    className="inline-flex h-9 w-full items-center justify-between rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-3.5 text-xs font-medium text-[#161616] transition-gamja hover:bg-[#f3f3f3]"
                  >
                    <span>
                      {authStatus?.saml_label
                        ? `Sign in with ${authStatus.saml_label}`
                        : t('login.saml', undefined, locale)}
                    </span>
                    <ExternalLink className="h-3.5 w-3.5 text-[#595959]" />
                  </a>
                )}
              </div>
            )}

            {localEnabled && ssoEnabled && (
              <div className="relative flex items-center py-1">
                <div className="h-px flex-1 bg-[#efefef]" />
                <span className="px-2.5 text-[11px] font-medium text-[#666666] uppercase">
                  {t('login.local', undefined, locale)}
                </span>
                <div className="h-px flex-1 bg-[#efefef]" />
              </div>
            )}

            {localEnabled && (
              <form onSubmit={handleSubmit} className="space-y-3">
                <div className="space-y-1.5">
                  <label
                    htmlFor="login-username"
                    className="block text-xs font-medium text-[#161616]"
                  >
                    {t('login.account', undefined, locale)}
                  </label>
                  <Input
                    id="login-username"
                    name="username"
                    value="admin"
                    readOnly
                    autoComplete="username"
                    className="bg-[#fafafa] font-mono-gamja text-[#595959]"
                  />
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="login-password"
                    className="block text-xs font-medium text-[#161616]"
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
                    placeholder={t('login.password', undefined, locale)}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    disabled={busy}
                  />
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  size="lg"
                  className="w-full justify-between"
                  disabled={busy || !password}
                >
                  <span>{busy ? 'Signing in...' : t('login.submit', undefined, locale)}</span>
                  <ChevronRight className="h-4 w-4" />
                </Button>
              </form>
            )}

            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {!anyEnabled && (
              <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] px-3 py-2.5 text-xs text-[#595959]">
                {t('login.unavailable', undefined, locale)}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
