'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import ScanBox from '@/components/ScanBox';

export default function NewScanPage() {
  const router = useRouter();
  const [initial, setInitial] = useState<string | null>(null);

  // ?target= pre-fills the box (used by "Scan again").
  useEffect(() => {
    setInitial(new URLSearchParams(window.location.search).get('target') ?? '');
  }, []);

  return (
    <div className="max-w-[44rem] animate-rise">
      <h1 className="text-[clamp(2rem,4vw,2.75rem)] font-semibold leading-tight tracking-[-0.03em]">Scan a domain</h1>
      <p className="mt-3 max-w-[36rem] text-[1.0625rem] leading-[1.6] text-ink-2">
        Quantum Vault connects to the domain over TLS, reads every algorithm it negotiates and its
        certificate chain, and builds a report with a migration plan.
      </p>
      <div className="mt-8">
        {initial !== null && (
          <ScanBox
            initial={initial}
            onResult={(r) => {
              if (r.scan_id) router.push(`/scan/${r.scan_id}`);
            }}
          />
        )}
      </div>
      <dl className="mt-10 grid gap-6 border-t border-rule pt-8 text-[0.9375rem] sm:grid-cols-3">
        <div>
          <dt className="font-semibold">What it touches</dt>
          <dd className="mt-1 text-ink-2">One TLS connection on port 443, like a browser visiting the site.</dd>
        </div>
        <div>
          <dt className="font-semibold">How long</dt>
          <dd className="mt-1 text-ink-2">Usually 15 to 30 seconds, including the PDF.</dd>
        </div>
        <div>
          <dt className="font-semibold">Daily limit</dt>
          <dd className="mt-1 text-ink-2">5 scans as a guest, 20 with a free account.</dd>
        </div>
      </dl>
    </div>
  );
}
