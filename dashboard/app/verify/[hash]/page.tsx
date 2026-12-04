'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useEffect, useState } from 'react';
import SiteHeader from '@/components/SiteHeader';
import { verifyReport, type VerifyResponse } from '@/lib/api';
import { formatDate } from '@/lib/crypto';

export default function VerifyPage() {
  const { hash } = useParams<{ hash: string }>();
  const [res, setRes] = useState<VerifyResponse | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    verifyReport(hash).then(setRes).catch(() => setFailed(true));
  }, [hash]);

  const ok = res?.verified;

  return (
    <div className="flex min-h-screen flex-col">
      <SiteHeader variant="public" />
      <main id="main" className="mx-auto w-full max-w-[44rem] flex-1 px-5 py-14 sm:px-8 sm:py-20">
        <p className="text-[0.9375rem] text-ink-3">Report verification</p>

        {!res && !failed && (
          <div role="status" className="mt-4 h-40 animate-pulse rounded-[10px] bg-rule-2" aria-label="Checking report" />
        )}

        {failed && (
          <>
            <h1 className="mt-2 text-[2.25rem] font-semibold tracking-[-0.03em]">Verification unavailable</h1>
            <p className="mt-3 text-ink-2">The verification service could not be reached. Try again in a minute.</p>
          </>
        )}

        {res && (
          <div className="animate-rise">
            <h1 className={`mt-2 flex items-center gap-3 text-[clamp(2rem,5vw,2.75rem)] font-semibold tracking-[-0.03em] ${ok ? 'text-safe' : 'text-breaks'}`}>
              <svg width="34" height="34" viewBox="0 0 24 24" aria-hidden="true">
                <circle cx="12" cy="12" r="10.5" fill="none" stroke="currentColor" strokeWidth="2" />
                {ok ? (
                  <path d="M7 12.5l3.2 3.2L17 9" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
                ) : (
                  <path d="M8.5 8.5l7 7M15.5 8.5l-7 7" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" />
                )}
              </svg>
              {ok ? 'Genuine report' : 'Not a valid report'}
            </h1>
            <p className="mt-3 text-[1.0625rem] text-ink-2">
              {ok
                ? 'This report was issued by Quantum Vault and matches the scan on record.'
                : res.message || 'No Quantum Vault scan matches this code. The report may have been altered or the link mistyped.'}
            </p>

            {ok && (
              <dl className="mt-8 divide-y divide-rule rounded-[10px] border border-rule bg-sheet">
                <Row label="Domain"><span className="algo">{res.target}</span></Row>
                <Row label="Scanned">{formatDate(res.scan_time)}</Row>
                <Row label="Readiness score"><span className="tabular-nums">{res.risk_score}/100</span></Row>
                <Row label="Findings"><span className="tabular-nums">{res.finding_count} ({res.critical_count} break under quantum attack)</span></Row>
              </dl>
            )}

            <p className="mt-8 break-all text-[0.8125rem] text-ink-3">
              Verification code <span className="algo text-ink-2">{hash}</span>
            </p>
            <Link href="/" className="btn btn-quiet mt-6">Scan your own domain</Link>
          </div>
        )}
      </main>
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap justify-between gap-2 px-5 py-4 text-[0.9375rem]">
      <dt className="text-ink-3">{label}</dt>
      <dd className="font-medium">{children}</dd>
    </div>
  );
}
