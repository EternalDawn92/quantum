'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import Wordmark from '@/components/Wordmark';
import { Endorsement } from '@/components/DeltaSenseMark';
import { useAuth } from '@/lib/auth';
import { useLang } from '@/lib/i18n';
import { SITE } from '@/lib/site';

/**
 * One header for the whole product.
 * - public: marketing links + "Work with me"
 * - app: product navigation + account state (guest or signed in)
 * The language switch is always visible, on every screen size.
 */
export default function SiteHeader({ variant }: { variant: 'public' | 'app'; tone?: 'light' | 'dark' }) {
  const { t } = useLang();
  return (
    <header className="sticky top-0 z-30 border-b border-white/10 bg-paper/75 backdrop-blur-md">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:start-4 focus:top-3 focus:z-50 focus:bg-sheet focus:px-3 focus:py-2">
        {t.skip}
      </a>
      <div className="mx-auto flex h-16 w-full max-w-[76rem] items-center justify-between gap-4 px-5 sm:gap-6 sm:px-8">
        <div className="flex min-w-0 items-center gap-4">
          <Wordmark href="/" />
          <span className="hidden h-5 w-px bg-white/15 lg:block" aria-hidden="true" />
          <span className="hidden lg:inline-flex"><Endorsement onDark label={t.endorsement} /></span>
        </div>
        <div className="flex items-center gap-3 sm:gap-5">
          {variant === 'public' ? <PublicNav /> : <AppNav />}
          <LangSwitch />
        </div>
      </div>
    </header>
  );
}

/** Shows the *other* language in its own script, so anyone can find it. */
export function LangSwitch() {
  const { t, toggle, lang } = useLang();
  return (
    <button
      type="button"
      onClick={toggle}
      aria-label={t.switchLabel}
      lang={lang === 'ar' ? 'en' : 'ar'}
      className="group relative inline-flex h-10 shrink-0 items-center gap-2 rounded-full p-[1.5px] text-[0.9375rem] font-semibold text-white"
    >
      <span aria-hidden="true" className="spectrum-line absolute inset-0 rounded-full opacity-80 transition-opacity group-hover:opacity-100" />
      <span className="relative inline-flex h-full items-center gap-2 rounded-full bg-paper px-3.5 transition-colors group-hover:bg-[#10153a]">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
          <circle cx="12" cy="12" r="9" />
          <path d="M3 12h18M12 3c2.6 2.8 3.9 5.8 3.9 9s-1.3 6.2-3.9 9c-2.6-2.8-3.9-5.8-3.9-9S9.4 5.8 12 3z" />
        </svg>
        <span className={lang === 'ar' ? 'font-[family-name:var(--font-familjen)]' : 'font-[family-name:var(--font-arabic)]'}>{t.switchTo}</span>
      </span>
    </button>
  );
}

function PublicNav() {
  const { t } = useLang();
  return (
    <nav aria-label="Main" className="flex items-center gap-6 text-[0.9375rem]">
      <a href="#how" className="hidden text-ink-2 hover:text-ink md:inline">{t.nav.how}</a>
      <a href="#why-now" className="hidden text-ink-2 hover:text-ink md:inline">{t.nav.why}</a>
      <a href={SITE.github} target="_blank" rel="noopener" className="hidden text-ink-2 hover:text-ink lg:inline">{t.nav.source}</a>
      <Link href="/dashboard" className="hidden text-ink-2 hover:text-ink sm:inline">{t.nav.myScans}</Link>
      <a href="#founder" className="btn btn-quiet hidden h-10 px-4 text-[0.875rem] sm:inline-flex">{t.nav.work}</a>
    </nav>
  );
}

function AppNav() {
  const pathname = usePathname();
  const router = useRouter();
  const { user, isGuest, signOut } = useAuth();
  const { t, lang } = useLang();
  const ar = lang === 'ar';
  const links = [
    { href: '/dashboard', label: t.nav.myScans, mobile: true },
    { href: '/new-scan', label: ar ? 'فحص جديد' : 'New scan', mobile: false },
  ];
  return (
    <nav aria-label="Main" className="flex items-center gap-4 text-[0.9375rem] sm:gap-5">
      {links.map((l) => {
        const active = pathname?.startsWith(l.href);
        return (
          <Link
            key={l.href}
            href={l.href}
            aria-current={active ? 'page' : undefined}
            className={`whitespace-nowrap ${l.mobile ? '' : 'hidden sm:inline'} ${active ? 'font-semibold text-ink' : 'text-ink-2 hover:text-ink'}`}
          >
            {l.label}
          </Link>
        );
      })}
      <span className="hidden h-5 w-px bg-white/15 sm:block" aria-hidden="true" />
      {isGuest || !user ? (
        <Link href="/login?mode=signup" className="btn btn-quiet hidden h-10 px-3 text-[0.875rem] sm:inline-flex sm:px-4">
          {ar ? 'احفظ فحوصاتي' : 'Save my scans'}
        </Link>
      ) : (
        <span className="flex items-center gap-4">
          <span className="hidden max-w-[12rem] truncate text-[0.875rem] text-ink-3 md:inline">{user.email}</span>
          <button
            type="button"
            onClick={async () => { await signOut(); router.push('/'); }}
            className="text-[0.875rem] text-ink-2 hover:text-ink"
          >
            {ar ? 'تسجيل الخروج' : 'Sign out'}
          </button>
        </span>
      )}
    </nav>
  );
}
