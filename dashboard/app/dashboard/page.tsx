'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useCallback, useEffect, useState } from 'react';
import ScanBox from '@/components/ScanBox';
import { getScans, type ScanListItem } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { VERDICT, bandOf, formatDate } from '@/lib/crypto';

export default function DashboardPage() {
  const router = useRouter();
  const { isGuest } = useAuth();
  const [scans, setScans] = useState<ScanListItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setScans(await getScans());
      setError(null);
    } catch {
      setError('Your scans could not be loaded.');
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  return (
    <div className="animate-rise">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[clamp(2rem,4vw,2.75rem)] font-semibold leading-tight tracking-[-0.03em]">My scans</h1>
          <p className="mt-1 text-[1rem] text-ink-2">
            {scans === null ? 'Loading…' : `${scans.length} ${scans.length === 1 ? 'domain' : 'domains'} scanned`}
          </p>
        </div>
        <Link href="/new-scan" className="btn btn-primary">Scan a domain</Link>
      </div>

      {isGuest && (
        <p className="mt-6 rounded-[6px] border border-rule bg-sheet px-4 py-3 text-[0.9375rem] text-ink-2">
          These scans belong to this browser’s guest session.{' '}
          <Link href="/login?mode=signup" className="font-semibold text-prussian underline underline-offset-2">
            Create an account
          </Link>{' '}
          to keep them and raise your daily limit.
        </p>
      )}

      <div className="mt-8">
        {error ? (
          <div className="rounded-[8px] border border-rule bg-sheet p-8">
            <p className="text-breaks">{error}</p>
            <button type="button" onClick={load} className="btn btn-quiet mt-4">Try again</button>
          </div>
        ) : scans === null ? (
          <SkeletonRows />
        ) : scans.length === 0 ? (
          <div className="rounded-[10px] border border-rule bg-sheet p-6 sm:p-10">
            <h2 className="text-[1.375rem] font-semibold tracking-[-0.02em]">Run your first scan</h2>
            <p className="mt-2 max-w-[34rem] text-ink-2">
              Enter a domain and Quantum Vault will show which parts of its encryption a quantum computer will break.
            </p>
            <div className="mt-6 max-w-[36rem]">
              <ScanBox size="md" onResult={(r) => r.scan_id && router.push(`/scan/${r.scan_id}`)} />
            </div>
          </div>
        ) : (
          <ScanList scans={scans} />
        )}
      </div>
    </div>
  );
}

function ScanList({ scans }: { scans: ScanListItem[] }) {
  return (
    <div className="overflow-hidden rounded-[10px] border border-rule bg-sheet">
      <table className="w-full border-collapse text-left">
        <thead className="hidden sm:table-header-group">
          <tr className="border-b border-rule text-[0.8125rem] text-ink-3">
            <th scope="col" className="px-6 py-3 font-medium">Domain</th>
            <th scope="col" className="px-4 py-3 font-medium">Readiness</th>
            <th scope="col" className="px-4 py-3 font-medium">Breaks under quantum</th>
            <th scope="col" className="px-4 py-3 font-medium">Scanned</th>
            <th scope="col" className="px-6 py-3"><span className="sr-only">Open</span></th>
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => {
            const band = bandOf(s.risk_score);
            const v = VERDICT[band.verdict];
            return (
              <tr key={s.scan_id} className="group relative block border-b border-rule-2 last:border-0 hover:bg-white/[0.03] sm:table-row">
                <td className="block px-5 pt-4 sm:table-cell sm:px-6 sm:py-4">
                  <Link href={`/scan/${s.scan_id}`} className="algo text-[1rem] text-ink after:absolute after:inset-0">
                    {s.target}
                  </Link>
                </td>
                <td className="block px-5 pt-2 sm:table-cell sm:px-4 sm:py-4">
                  <span className="mr-2 font-semibold tabular-nums">{s.risk_score}</span>
                  <span className={`rounded-full px-2 py-0.5 text-[0.75rem] font-semibold ${v.wash} ${v.text}`}>{band.label}</span>
                </td>
                <td className="inline-block px-5 pt-2 text-[0.9375rem] text-ink-2 tabular-nums sm:table-cell sm:px-4 sm:py-4">
                  {s.critical_count} of {s.finding_count} algorithms
                </td>
                <td className="inline-block pb-4 pt-2 text-[0.9375rem] text-ink-3 sm:table-cell sm:px-4 sm:py-4">
                  {formatDate(s.scan_time)}
                </td>
                <td className="hidden px-6 py-4 text-right text-[0.9375rem] font-semibold text-prussian sm:table-cell">
                  <span className="opacity-0 transition-opacity group-hover:opacity-100">Open</span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function SkeletonRows() {
  return (
    <div className="space-y-px overflow-hidden rounded-[10px] border border-rule bg-rule-2" aria-hidden="true">
      {[0, 1, 2].map((i) => (
        <div key={i} className="flex animate-pulse items-center gap-6 bg-sheet px-6 py-5">
          <span className="h-4 w-48 rounded bg-rule-2" />
          <span className="h-4 w-24 rounded bg-rule-2" />
          <span className="ml-auto h-4 w-20 rounded bg-rule-2" />
        </div>
      ))}
    </div>
  );
}
