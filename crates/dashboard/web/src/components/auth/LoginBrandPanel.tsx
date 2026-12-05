import { GamjaMark } from '@/components/brand/GamjaMark';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

const SURFACES = ['S3', 'NFS', 'OCI', 'Tables', 'Vectors'];
const CHIP_DELAYS = [
  '[animation-delay:520ms]',
  '[animation-delay:580ms]',
  '[animation-delay:640ms]',
  '[animation-delay:700ms]',
  '[animation-delay:760ms]',
];
const RIPPLE_DELAYS = ['[animation-delay:0s]', '[animation-delay:1.6s]', '[animation-delay:3.2s]'];

/**
 * Wide-screen brand side of the sign-in page: the inverse logotype, the potato mark floating
 * over slow replication ripples, and one line on what Gamja is. Decorative; the form works
 * without it and it is hidden below `lg`.
 */
export function LoginBrandPanel({ locale }: { locale: Locale }) {
  return (
    <aside className="login-brand relative m-3 hidden overflow-hidden rounded-3xl bg-rail p-10 text-rail-ink lg:flex lg:flex-col">
      <img
        src="/console/assets/brand/logo-inverse.svg"
        alt="Gamja"
        className="login-enter relative h-7 w-fit"
      />

      <div className="relative grid flex-1 place-items-center">
        {RIPPLE_DELAYS.map((delay) => (
          <span
            key={delay}
            aria-hidden
            className={`brand-ripple absolute h-72 w-72 rounded-full border border-rail-border ${delay}`}
          />
        ))}
        <div className="brand-pop">
          <div className="brand-float">
            <GamjaMark liveEyes eyeClassName="fill-rail-muted" className="h-44 w-auto text-rail-ink drop-shadow-2xl" />
          </div>
        </div>
      </div>

      <div className="relative max-w-md space-y-4">
        <h2 className="login-enter text-2xl leading-snug font-semibold tracking-tight [animation-delay:360ms]">
          {t('login.brand_headline', undefined, locale)}
        </h2>
        <p className="login-enter text-sm text-rail-muted [animation-delay:440ms]">
          {t('login.brand_body', undefined, locale)}
        </p>
        <ul className="flex flex-wrap gap-1.5">
          {SURFACES.map((surface, i) => (
            <li
              key={surface}
              className={`login-enter rounded-full border border-rail-border bg-rail-surface px-2.5 py-1 text-2xs font-medium text-rail-secondary ${CHIP_DELAYS[i]}`}
            >
              {surface}
            </li>
          ))}
        </ul>
      </div>
    </aside>
  );
}
