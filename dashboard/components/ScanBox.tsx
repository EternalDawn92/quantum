'use client';

import { useEffect, useRef, useState } from 'react';
import { scanDomain, type ScanDetail } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import type { Dict } from '@/lib/dict';
import { useLang } from '@/lib/i18n';

export function cleanDomain(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^[a-z]+:\/\//, '')
    .split(/[/?#]/)[0]
    .replace(/:\d+$/, '')
    .replace(/\.$/, '');
}

const DOMAIN_RE = /^(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/;

/**
 * A readable message for a failed scan. The API answers in English; when the
 * page is in Arabic, known statuses get Arabic text instead.
 */
export function errorMessage(err: unknown, t?: Dict['scan']): string {
  const e = err as { response?: { status?: number; data?: { detail?: unknown } }; message?: string };
  const status = e.response?.status;
  const detail = e.response?.data?.detail;
  if (t?.errQuota && status === 429) return t.errQuota;
  if (t?.errNoTls && status === 422) return t.errNoTls;
  if (t?.errTarget && status === 400) return t.errTarget;
  if (typeof detail === 'string' && !t?.errQuota) return detail;
  if (status === 401) return t?.errExpired ?? 'Your session expired. Reload the page and try again.';
  if (!e.response) return t?.errOffline ?? 'The scanner could not be reached. Check your connection and try again.';
  return t?.errGeneric ?? 'The scan could not be completed. Try again in a minute.';
}

/**
 * Domain input that runs a full scan as the current (guest or signed-in)
 * user and hands the result to `onResult`.
 */
export default function ScanBox({
  onResult,
  onBusyChange,
  initial = '',
  size = 'lg',
}: {
  onResult: (scan: ScanDetail & { playbook?: unknown }) => void;
  onBusyChange?: (busy: boolean) => void;
  initial?: string;
  size?: 'lg' | 'md';
  tone?: 'light' | 'dark';
}) {
  const { user, loading } = useAuth();
  const { t } = useLang();
  const s = t.scan;
  const [value, setValue] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => () => { if (timer.current) clearInterval(timer.current); }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const target = cleanDomain(value);
    setValue(target);
    if (!DOMAIN_RE.test(target)) {
      setError(s.errInvalid);
      return;
    }
    if (!user) {
      setError(loading ? s.errConnecting : s.errAuth);
      return;
    }
    setError(null);
    setBusy(true);
    onBusyChange?.(true);
    setStep(0);
    timer.current = setInterval(() => setStep((n) => Math.min(n + 1, s.steps.length - 1)), 2600);
    try {
      const result = await scanDomain(target, true);
      onResult(result as ScanDetail);
    } catch (err) {
      setError(errorMessage(err, s));
    } finally {
      if (timer.current) clearInterval(timer.current);
      setBusy(false);
      onBusyChange?.(false);
    }
  }

  const tall = size === 'lg' ? 'h-14 text-[1.0625rem]' : 'h-12';

  return (
    <form onSubmit={submit} noValidate className="w-full">
      <label htmlFor="scan-domain" className="sr-only">{s.label}</label>
      <div className="flex flex-col gap-2 sm:flex-row">
        <input
          id="scan-domain"
          dir="ltr"
          className={`field algo ${tall} placeholder:text-ink-3`}
          placeholder="yourcompany.com"
          inputMode="url"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          disabled={busy}
          aria-invalid={!!error}
          aria-describedby="scan-status"
        />
        <button type="submit" className={`btn btn-primary ${tall} sm:px-7`} disabled={busy}>
          {busy ? s.busy : s.button}
        </button>
      </div>
      <p id="scan-status" role="status" aria-live="polite" className="mt-3 min-h-[1.5rem] text-[0.875rem]">
        {error ? (
          <span className="text-breaks">{error}</span>
        ) : busy ? (
          <span className="text-ink-2">
            <span className="me-2 inline-block h-2 w-2 animate-pulse rounded-full bg-q-teal align-middle" />
            {s.steps[step]}. {s.duration}
          </span>
        ) : (
          <span className="text-ink-3">{s.idle}</span>
        )}
      </p>
      <p className="mt-1 max-w-[40rem] text-[0.8125rem] leading-snug text-ink-3">{s.privacy}</p>
    </form>
  );
}
