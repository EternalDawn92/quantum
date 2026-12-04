'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import SiteHeader from '@/components/SiteHeader';
import { useAuth } from '@/lib/auth';
import { useLang } from '@/lib/i18n';

type Mode = 'login' | 'signup';

export default function LoginPage() {
  const [mode, setMode] = useState<Mode>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const { signIn, signUp, isGuest } = useAuth();
  const { t } = useLang();
  const L = t.login;
  const router = useRouter();

  // /login?mode=signup opens straight on the create-account form (guest upgrade).
  useEffect(() => {
    if (new URLSearchParams(window.location.search).get('mode') === 'signup') setMode('signup');
  }, []);

  const switchMode = (next: Mode) => { setMode(next); setError(''); setConfirm(''); };

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (mode === 'signup' && password !== confirm) {
      setError(L.mismatch);
      return;
    }
    setSubmitting(true);
    try {
      if (mode === 'login') await signIn(email, password);
      else await signUp(email, password);
      const next = new URLSearchParams(window.location.search).get('next') ?? '';
      router.push(next.startsWith('/') && !next.startsWith('//') ? next : '/dashboard');
    } catch (err: unknown) {
      const code = (err as { code?: string }).code ?? '';
      setError(L.errors[code] ?? L.errors.default);
    } finally {
      setSubmitting(false);
    }
  }

  const signup = mode === 'signup';

  return (
    <div className="flex min-h-screen flex-col">
      <SiteHeader variant="public" />
      <main id="main" className="mx-auto grid w-full max-w-[76rem] flex-1 gap-12 px-5 py-14 sm:px-8 lg:grid-cols-[1fr_minmax(0,26rem)] lg:gap-24 lg:py-24">
        <div className="max-w-[34rem] animate-rise">
          <h1 className="text-[clamp(2.25rem,4.5vw,3.5rem)] font-semibold leading-[1.02] tracking-[-0.035em]">
            {signup ? L.titleSignup : L.titleLogin}
          </h1>
          <p className="mt-5 text-[1.125rem] leading-[1.6] text-ink-2">
            {signup ? (isGuest ? L.subGuest : L.subSignup) : L.subLogin}
          </p>
          <p className="mt-8 text-[0.9375rem] text-ink-3">
            {L.noAccount}{' '}
            <Link href="/" className="text-prussian underline underline-offset-2">{L.guestLink}</Link>
          </p>
        </div>

        <form onSubmit={submit} noValidate className="h-fit rounded-[10px] border border-rule bg-sheet p-6 shadow-[0_40px_90px_-40px_rgba(0,0,0,0.9)] sm:p-8 animate-rise [animation-delay:80ms]">
          <h2 className="text-[1.25rem] font-semibold tracking-[-0.015em]">{signup ? L.formSignup : L.formLogin}</h2>

          <label htmlFor="email" className="mt-6 block text-[0.875rem] font-medium">{L.email}</label>
          <input id="email" type="email" dir="ltr" autoComplete="email" required className="field mt-1.5" value={email} onChange={(e) => setEmail(e.target.value)} />

          <label htmlFor="password" className="mt-4 block text-[0.875rem] font-medium">{L.password}</label>
          <input id="password" type="password" required minLength={6} autoComplete={signup ? 'new-password' : 'current-password'} className="field mt-1.5" value={password} onChange={(e) => setPassword(e.target.value)} />

          {signup && (
            <>
              <label htmlFor="confirm" className="mt-4 block text-[0.875rem] font-medium">{L.confirm}</label>
              <input id="confirm" type="password" required autoComplete="new-password" className="field mt-1.5" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
            </>
          )}

          <p role="alert" className="mt-4 min-h-[1.25rem] text-[0.875rem] text-breaks">{error}</p>

          <button type="submit" disabled={submitting} className="btn btn-primary mt-2 w-full">
            {submitting ? (signup ? L.creating : L.signingIn) : signup ? L.submitSignup : L.submitLogin}
          </button>

          {!signup && (
            <>
              <div className="my-5 flex items-center gap-3 text-[0.8125rem] text-ink-3" aria-hidden="true">
                <span className="h-px flex-1 bg-rule" />{L.or}<span className="h-px flex-1 bg-rule" />
              </div>
              <Link href="/" className="btn btn-quiet w-full">{L.continueGuest}</Link>
              <p className="mt-2 text-center text-[0.8125rem] text-ink-3">{L.guestNote}</p>
            </>
          )}

          <p className="mt-5 text-center text-[0.9375rem] text-ink-2">
            {signup ? L.haveAccount : L.newHere}
            <button type="button" onClick={() => switchMode(signup ? 'login' : 'signup')} className="font-semibold text-prussian underline underline-offset-2">
              {signup ? L.toLogin : L.toSignup}
            </button>
          </p>
        </form>
      </main>
    </div>
  );
}
