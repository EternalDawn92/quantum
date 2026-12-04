'use client';

import Link from 'next/link';
import { sendEmailVerification } from 'firebase/auth';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { getAdminScans, type AdminScan } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { VERDICT, bandOf } from '@/lib/crypto';
import { auth } from '@/lib/firebase';

type Gate = 'loading' | 'ok' | 'guest' | 'verify_email' | 'not_admin' | 'error';

/**
 * Private view of every scan run on the site: what was scanned, when, the
 * score, and whether a signed-up user (email shown) or a guest ran it.
 * The API decides who is an admin; this page only explains the refusal.
 */
export default function AdminPage() {
  const { user, isGuest } = useAuth();
  const [gate, setGate] = useState<Gate>('loading');
  const [scans, setScans] = useState<AdminScan[]>([]);
  const [query, setQuery] = useState('');
  const [peopleOnly, setPeopleOnly] = useState(false);
  const [note, setNote] = useState('');

  const load = useCallback(async () => {
    if (isGuest) { setGate('guest'); return; }
    setGate('loading');
    try {
      setScans(await getAdminScans());
      setGate('ok');
    } catch (err) {
      const e = err as { response?: { status?: number; data?: { detail?: string } } };
      const detail = e.response?.data?.detail;
      if (e.response?.status === 403 && (detail === 'verify_email' || detail === 'not_admin')) setGate(detail);
      else setGate('error');
    }
  }, [isGuest]);

  useEffect(() => { if (user) load(); }, [user, load]);

  async function sendVerification() {
    if (!auth?.currentUser) return;
    try {
      await sendEmailVerification(auth.currentUser);
      setNote(`Verification email sent to ${auth.currentUser.email}. Open the link, then press “I’ve verified”.`);
    } catch {
      setNote('The email could not be sent. Wait a minute and try again.');
    }
  }

  async function recheck() {
    if (!auth?.currentUser) return;
    await auth.currentUser.reload();
    await auth.currentUser.getIdToken(true); // fresh token carries email_verified
    setNote('');
    load();
  }

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return scans.filter((s) =>
      (!peopleOnly || !s.guest) &&
      (!q || s.target.toLowerCase().includes(q) || (s.email ?? '').toLowerCase().includes(q)),
    );
  }, [scans, query, peopleOnly]);

  const stats = useMemo(() => {
    const dayAgo = Date.now() - 24 * 3600 * 1000;
    return {
      scans: scans.length,
      domains: new Set(scans.map((s) => s.target)).size,
      people: new Set(scans.filter((s) => s.email).map((s) => s.email)).size,
      today: scans.filter((s) => new Date(s.scan_time).getTime() > dayAgo).length,
    };
  }, [scans]);

  if (gate !== 'ok') {
    return (
      <Notice gate={gate} email={user?.email ?? ''} note={note} onSend={sendVerification} onRecheck={recheck} onRetry={load} />
    );
  }

  return (
    <div className="animate-rise">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[clamp(2rem,4vw,2.75rem)] font-semibold leading-tight tracking-[-0.03em]">All scans</h1>
          <p className="mt-1 text-[1rem] text-ink-2">Every completed scan on the site, newest first. Only you can see this page.</p>
        </div>
        <div className="flex gap-2">
          <button type="button" onClick={load} className="btn btn-quiet">Refresh</button>
          <button type="button" onClick={() => downloadCsv(shown)} className="btn btn-primary" disabled={!shown.length}>
            Export CSV
          </button>
        </div>
      </div>

      <dl className="mt-8 grid grid-cols-2 gap-px overflow-hidden rounded-[10px] border border-rule bg-rule sm:grid-cols-4">
        {[
          ['Scans', stats.scans],
          ['Domains', stats.domains],
          ['Signed-up people', stats.people],
          ['Last 24 hours', stats.today],
        ].map(([label, value]) => (
          <div key={label} className="bg-sheet px-5 py-4">
            <dt className="text-[0.8125rem] text-ink-3">{label}</dt>
            <dd className="mt-1 text-[1.75rem] font-semibold tabular-nums tracking-[-0.02em]">{value}</dd>
          </div>
        ))}
      </dl>

      <div className="mt-8 flex flex-wrap items-center gap-4">
        <label htmlFor="admin-filter" className="sr-only">Filter by domain or email</label>
        <input
          id="admin-filter"
          dir="ltr"
          className="field h-11 max-w-[22rem]"
          placeholder="Filter by domain or email"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <label className="flex items-center gap-2 text-[0.9375rem] text-ink-2">
          <input type="checkbox" checked={peopleOnly} onChange={(e) => setPeopleOnly(e.target.checked)} className="h-4 w-4 accent-[#a59bff]" />
          Signed-up people only
        </label>
        <span className="text-[0.875rem] text-ink-3">{shown.length} shown</span>
      </div>

      <div className="mt-4 overflow-x-auto rounded-[10px] border border-rule bg-sheet">
        <table className="w-full min-w-[44rem] border-collapse text-left">
          <thead>
            <tr className="border-b border-rule text-[0.8125rem] text-ink-3">
              <th scope="col" className="px-5 py-3 font-medium">Domain</th>
              <th scope="col" className="px-4 py-3 font-medium">Readiness</th>
              <th scope="col" className="px-4 py-3 font-medium">Scanned by</th>
              <th scope="col" className="px-5 py-3 font-medium">When</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((s) => {
              const band = bandOf(s.risk_score ?? 0);
              const v = VERDICT[band.verdict];
              return (
                <tr key={s.scan_id} className="border-b border-rule-2 last:border-0">
                  <td className="px-5 py-3">
                    {s.scan_hash ? (
                      <Link href={`/verify/${s.scan_hash}`} target="_blank" className="algo text-ink hover:text-prussian">
                        {s.target}
                      </Link>
                    ) : (
                      <span className="algo text-ink">{s.target}</span>
                    )}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span className="mr-2 font-semibold tabular-nums">{s.risk_score}</span>
                    <span className={`rounded-full px-2 py-0.5 text-[0.75rem] font-semibold ${v.wash} ${v.text}`}>{band.label}</span>
                  </td>
                  <td className="px-4 py-3 text-[0.9375rem]">
                    {s.email ? <span className="algo text-ink">{s.email}</span> : <span className="text-ink-3">Guest</span>}
                  </td>
                  <td className="px-5 py-3 whitespace-nowrap text-[0.9375rem] text-ink-2 tabular-nums">{formatWhen(s.scan_time)}</td>
                </tr>
              );
            })}
            {!shown.length && (
              <tr>
                <td colSpan={4} className="px-5 py-10 text-center text-ink-3">
                  {scans.length ? 'No scans match this filter.' : 'No scans yet. They appear here as people use the site.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Notice({
  gate, email, note, onSend, onRecheck, onRetry,
}: {
  gate: Gate; email: string; note: string;
  onSend: () => void; onRecheck: () => void; onRetry: () => void;
}) {
  if (gate === 'loading') {
    return <p className="text-ink-2" role="status">Loading scans…</p>;
  }
  const box = 'max-w-[36rem] rounded-[10px] border border-rule bg-sheet p-6 sm:p-8';
  if (gate === 'guest') {
    return (
      <div className={box}>
        <h1 className="text-[1.5rem] font-semibold tracking-[-0.02em]">Admin sign-in</h1>
        <p className="mt-2 text-ink-2">Sign in with the admin account to see every scan.</p>
        <Link href="/login?next=/admin" className="btn btn-primary mt-6">Sign in</Link>
      </div>
    );
  }
  if (gate === 'verify_email') {
    return (
      <div className={box}>
        <h1 className="text-[1.5rem] font-semibold tracking-[-0.02em]">Verify your email</h1>
        <p className="mt-2 text-ink-2">
          <span className="algo text-ink">{email}</span> is the admin address, but it hasn’t been verified yet.
          Send yourself a link, open it, then come back here.
        </p>
        <div className="mt-6 flex flex-wrap gap-2">
          <button type="button" onClick={onSend} className="btn btn-primary">Send verification email</button>
          <button type="button" onClick={onRecheck} className="btn btn-quiet">I’ve verified</button>
        </div>
        {note && <p className="mt-4 text-[0.9375rem] text-ink-2" role="status">{note}</p>}
      </div>
    );
  }
  if (gate === 'not_admin') {
    return (
      <div className={box}>
        <h1 className="text-[1.5rem] font-semibold tracking-[-0.02em]">Not an admin account</h1>
        <p className="mt-2 text-ink-2">
          You’re signed in as <span className="algo text-ink">{email}</span>, which doesn’t have access to this page.
        </p>
        <Link href="/dashboard" className="btn btn-quiet mt-6">Go to my scans</Link>
      </div>
    );
  }
  return (
    <div className={box}>
      <h1 className="text-[1.5rem] font-semibold tracking-[-0.02em]">Scans could not be loaded</h1>
      <p className="mt-2 text-ink-2">The scanner didn’t answer. Check your connection and try again.</p>
      <button type="button" onClick={onRetry} className="btn btn-quiet mt-6">Try again</button>
    </div>
  );
}

function formatWhen(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
}

function downloadCsv(rows: AdminScan[]) {
  const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const head = ['domain', 'score', 'readiness', 'scanned_by', 'scanned_at', 'quantum_breakable', 'algorithms'];
  const lines = rows.map((s) =>
    [s.target, s.risk_score, bandOf(s.risk_score ?? 0).label, s.email ?? 'guest', s.scan_time, s.critical_count, s.finding_count]
      .map(esc).join(','),
  );
  const blob = new Blob(['﻿' + [head.join(','), ...lines].join('\n')], { type: 'text/csv;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `quantum-vault-scans-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
}
