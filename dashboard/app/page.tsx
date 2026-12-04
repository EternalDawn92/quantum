'use client';

import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import VaultHero, { type VaultState } from '@/components/VaultHero';
import HandshakeSpecimen from '@/components/HandshakeSpecimen';
import ScanBox from '@/components/ScanBox';
import SiteHeader from '@/components/SiteHeader';
import { Mark } from '@/components/Wordmark';
import { Endorsement } from '@/components/DeltaSenseMark';
import type { ScanDetail } from '@/lib/api';
import { SAMPLE_FINDINGS, VERDICT, bandOf } from '@/lib/crypto';
import { useLang } from '@/lib/i18n';
import { SITE } from '@/lib/site';
import { resolveReportUrl } from '@/lib/report';

type Result = ScanDetail & { playbook?: { detected_stack?: string } | null };

/** Shared measures: one reading width and one rhythm for every section. */
const WRAP = 'mx-auto w-full max-w-[76rem] px-5 sm:px-8';
const H2 = 'text-[clamp(1.875rem,3.4vw,2.75rem)] font-semibold leading-[1.08] tracking-[-0.03em] text-ink';
const BODY = 'text-[1.0625rem] leading-[1.7] text-ink-2 sm:text-[1.125rem]';

export default function Landing() {
  const { t, lang } = useLang();
  const rtl = lang === 'ar';
  const [result, setResult] = useState<Result | null>(null);
  const [vault, setVault] = useState<VaultState>('idle');
  const sheet = useRef<HTMLElement>(null);

  // ?vault=scanning|broken|safe previews the hero states (used for design review).
  useEffect(() => {
    const v = new URLSearchParams(window.location.search).get('vault');
    if (v === 'scanning' || v === 'broken' || v === 'safe') setVault(v);
  }, []);

  function onResult(r: Result) {
    setResult(r);
    setVault(r.risk_score >= 85 ? 'safe' : 'broken');
    // Let the door react first, then bring the findings into view.
    window.setTimeout(() => sheet.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 1800);
  }

  return (
    <div className="flex min-h-screen flex-col">
      <SiteHeader variant="public" />

      <main id="main" className="flex-1">
        {/* Hero: the vault, in points of light */}
        <section className="relative -mt-16 overflow-hidden pt-16">
          <div
            aria-hidden="true"
            className={`pointer-events-none absolute inset-0 ${
              rtl
                ? 'bg-[radial-gradient(60%_70%_at_28%_50%,rgba(90,70,255,0.22),transparent_70%),radial-gradient(40%_50%_at_15%_80%,rgba(255,61,127,0.10),transparent_70%)]'
                : 'bg-[radial-gradient(60%_70%_at_72%_50%,rgba(90,70,255,0.22),transparent_70%),radial-gradient(40%_50%_at_85%_80%,rgba(255,61,127,0.10),transparent_70%)]'
            }`}
          />
          <VaultHero state={vault} flip={rtl} className="absolute inset-0 opacity-60 lg:opacity-100" />
          <div className={`relative ${WRAP} flex min-h-[min(52rem,calc(100svh-4rem))] items-end pb-14 pt-[46svh] lg:items-center lg:py-24`}>
            <div className="max-w-[40rem]">
              <h1 className="text-[clamp(2.6rem,5vw,4.1rem)] font-semibold leading-[0.98] tracking-[-0.04em] text-ink animate-rise">
                {t.hero.h1a} <br className="hidden sm:block" />
                {t.hero.h1b}
              </h1>
              <p className="mt-6 max-w-[31rem] text-[1.1875rem] leading-[1.6] text-ink-2 animate-rise [animation-delay:80ms]">
                {t.hero.lede}
              </p>
              <div className="mt-9 animate-rise [animation-delay:160ms]">
                <ScanBox onBusyChange={(busy) => busy && setVault('scanning')} onResult={(r) => onResult(r as Result)} />
              </div>
            </div>
          </div>
        </section>

        {/* Specimen sheet: the readable result */}
        <section ref={sheet} aria-labelledby="specimen-title" className={`${WRAP} mt-6 scroll-mt-24`}>
          <div className="overflow-hidden rounded-[16px] border border-rule bg-sheet shadow-[0_40px_90px_-40px_rgba(0,0,0,0.9)]">
            <div className="spectrum-line h-[2px] opacity-90" aria-hidden="true" />
            <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-3 border-b border-rule-2 px-5 py-6 sm:px-8">
              <div className="min-w-0">
                <h2 id="specimen-title" className="text-[1.125rem] font-semibold text-ink">
                  {result ? (
                    <>
                      {t.specimen.resultTitle(result.target)[0]}
                      <span className="algo font-medium">{result.target}</span>
                      {t.specimen.resultTitle(result.target)[2]}
                    </>
                  ) : (
                    t.specimen.sampleTitle
                  )}
                </h2>
                <p className="mt-1 text-[0.9375rem] text-ink-3">
                  {result ? t.specimen.resultSub(result.findings.length) : t.specimen.sampleSub}
                </p>
              </div>
              {result && <ScoreBadge score={result.risk_score} />}
            </div>

            <div className="px-5 py-9 sm:px-8 sm:py-11">
              <HandshakeSpecimen findings={result?.findings ?? SAMPLE_FINDINGS} runKey={result?.scan_id ?? 'sample'} />
            </div>

            {result && (
              <div className="flex flex-wrap items-center gap-3 border-t border-rule-2 px-5 py-5 sm:px-8">
                {result.scan_id && (
                  <Link href={`/scan/${result.scan_id}`} className="btn btn-primary">
                    {t.specimen.openReport}
                  </Link>
                )}
                {result.report_url && (
                  <a href={resolveReportUrl(result.report_url)} target="_blank" rel="noopener" className="btn btn-quiet">
                    {t.specimen.downloadPdf}
                  </a>
                )}
                <p className="text-[0.875rem] text-ink-3 sm:ms-auto">
                  {t.specimen.savedA}{' '}
                  <Link href="/login?mode=signup" className="text-prussian underline underline-offset-2">
                    {t.specimen.savedLink}
                  </Link>{' '}
                  {t.specimen.savedB}
                </p>
              </div>
            )}
          </div>
        </section>

        <WhyNow />
        <Outputs />
        <Founder />
        <Limits />
      </main>

      <Footer />
    </div>
  );
}

function ScoreBadge({ score }: { score: number }) {
  const { t } = useLang();
  const band = bandOf(score);
  const v = VERDICT[band.verdict];
  return (
    <div className="flex items-baseline gap-3">
      <span dir="ltr" className="text-[2.5rem] font-semibold leading-none tracking-[-0.03em] tabular-nums text-ink">
        {score}
        <span className="text-[1rem] font-medium text-ink-3">/100</span>
      </span>
      <span className={`rounded-full px-2.5 py-1 text-[0.8125rem] font-semibold ${v.wash} ${v.text}`}>{t.band[band.verdict]}</span>
    </div>
  );
}

/** Timeline dots take three stops of the spectrum, in order. */
const DOTS = ['bg-q-indigo', 'bg-q-magenta', 'bg-q-amber'];

function WhyNow() {
  const { t } = useLang();
  return (
    <section id="why-now" aria-labelledby="why-title" className={`${WRAP} relative pt-28 sm:pt-36`}>
      <div className="grid gap-12 lg:grid-cols-[minmax(0,27rem)_1fr] lg:gap-20">
        <div>
          <h2 id="why-title" className={H2}>{t.why.title}</h2>
          <p className={`mt-5 ${BODY}`}>{t.why.body}</p>
        </div>
        <ol className="relative">
          <span aria-hidden="true" className="absolute inset-y-2 start-0 w-px bg-gradient-to-b from-q-indigo via-q-magenta to-q-amber opacity-60" />
          {t.why.timeline.map((item, i) => (
            <li key={item.when} className="relative pb-11 ps-9 last:pb-0">
              <span aria-hidden="true" className={`absolute -start-[6px] top-[0.45rem] h-[13px] w-[13px] rounded-full ring-4 ring-paper ${DOTS[i]}`} />
              <p className="text-[0.9375rem] font-semibold tabular-nums text-prussian">{item.when}</p>
              <p className="mt-1 text-[1.25rem] font-semibold leading-snug tracking-[-0.01em] text-ink">{item.what}</p>
              <p className={`mt-2 max-w-[36rem] ${BODY}`}>{item.detail}</p>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}

const CONTROL_ROWS = [
  { algo: 'RSA-2048', sama: '4.3.1, 4.3.5', nca: '2-4-1, 2-4-3' },
  { algo: 'X25519', sama: '4.3.1, 4.3.2', nca: '2-4-1, 2-4-2' },
  { algo: 'AES-128-GCM', sama: '4.3.3', nca: '2-4-1' },
];

const PHASES = [
  { start: 0, weeks: 2, critical: true },
  { start: 2, weeks: 3, critical: false },
  { start: 2, weeks: 6, critical: true },
  { start: 2, weeks: 2, critical: false },
  { start: 8, weeks: 16, critical: true },
];
const TOTAL_WEEKS = 24;
const CRIT = 'bg-gradient-to-r from-q-violet to-q-magenta rtl:bg-gradient-to-l';

function Outputs() {
  const { t } = useLang();
  const o = t.outputs;
  return (
    <section id="how" aria-labelledby="how-title" className={`${WRAP} pt-28 sm:pt-36`}>
      <h2 id="how-title" className={`max-w-[42rem] ${H2}`}>{o.title}</h2>

      <div className="mt-12 grid gap-x-10 gap-y-14 lg:grid-cols-12">
        {/* Controls */}
        <div className="lg:col-span-5">
          <h3 className="text-[1.25rem] font-semibold tracking-[-0.01em] text-ink">{o.controlsTitle}</h3>
          <p className={`mt-2 ${BODY}`}>{o.controlsBody}</p>
          <table className="mt-6 w-full border-collapse text-start text-[0.9375rem]">
            <thead>
              <tr className="border-b border-ink/40 text-ink-3">
                <th scope="col" className="py-2 pe-3 text-start font-medium">{o.thAlgo}</th>
                <th scope="col" className="py-2 pe-3 text-start font-medium">{o.thSama}</th>
                <th scope="col" className="py-2 text-start font-medium">{o.thNca}</th>
              </tr>
            </thead>
            <tbody>
              {CONTROL_ROWS.map((r) => (
                <tr key={r.algo} className="border-b border-rule">
                  <td className="algo py-3 pe-3 text-ink">{r.algo}</td>
                  <td className="py-3 pe-3 tabular-nums text-ink-2"><span dir="ltr">{r.sama}</span></td>
                  <td className="py-3 tabular-nums text-ink-2"><span dir="ltr">{r.nca}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Playbook */}
        <div className="lg:col-span-7">
          <h3 className="text-[1.25rem] font-semibold tracking-[-0.01em] text-ink">{o.planTitle}</h3>
          <p className={`mt-2 ${BODY}`}>{o.planBody}</p>
          <figure className="mt-6 rounded-[12px] border border-rule bg-sheet p-5 sm:p-6">
            <figcaption className="flex flex-wrap items-baseline justify-between gap-2 text-[0.875rem] text-ink-3">
              <span>{o.planCaption}</span>
              <span className="tabular-nums">{o.planWeeks(TOTAL_WEEKS)}</span>
            </figcaption>
            <ul className="mt-5 space-y-3.5">
              {PHASES.map((p, i) => (
                <li key={i} className="grid grid-cols-[minmax(0,13.5rem)_1fr] items-center gap-3 text-[0.875rem]">
                  <span className="truncate text-ink-2">{o.phases[i]}</span>
                  <span className="relative h-5 rounded-[4px] bg-rule-2">
                    <span
                      className={`absolute inset-y-0 rounded-[4px] ${p.critical ? CRIT : 'bg-[#2e3670]'}`}
                      style={{ insetInlineStart: `${(p.start / TOTAL_WEEKS) * 100}%`, width: `${(p.weeks / TOTAL_WEEKS) * 100}%` }}
                    />
                  </span>
                </li>
              ))}
            </ul>
            <p className="mt-5 flex items-center gap-4 text-[0.8125rem] text-ink-3">
              <span className="inline-flex items-center gap-1.5"><span className={`h-2 w-3 rounded-sm ${CRIT}`} />{o.critical}</span>
              <span className="inline-flex items-center gap-1.5"><span className="h-2 w-3 rounded-sm bg-[#2e3670]" />{o.parallel}</span>
            </p>
          </figure>
        </div>

        {/* Verifiable report */}
        <div className="grid items-center gap-10 border-t border-rule pt-14 sm:grid-cols-[auto_1fr] lg:col-span-12">
          <ReportThumb />
          <div className="max-w-[36rem]">
            <h3 className="text-[1.25rem] font-semibold tracking-[-0.01em] text-ink">{o.verifyTitle}</h3>
            <p className={`mt-2 ${BODY}`}>{o.verifyBody}</p>
          </div>
        </div>
      </div>
    </section>
  );
}

/** The PDF really is a light document, so its thumbnail stays on paper. */
function ReportThumb() {
  return (
    <div aria-hidden="true" dir="ltr" className="relative h-[13.5rem] w-[10rem] rotate-[-2deg] rounded-[4px] bg-white p-4 text-[#0e1621] shadow-[0_30px_60px_-20px_rgba(140,82,255,0.45),0_0_0_1px_rgba(255,255,255,0.08)]">
      <div className="flex items-center gap-1.5"><Mark size={12} /><span className="text-[0.5rem] font-semibold">Quantum Vault</span></div>
      <div className="mt-4 h-1.5 w-20 rounded bg-[#0e1621]" />
      <div className="mt-1.5 h-1.5 w-14 rounded bg-[#cfd6de]" />
      <div className="mt-5 flex items-end gap-1">
        <span className="text-[1.5rem] font-semibold leading-none">15</span>
        <span className="mb-0.5 text-[0.5rem] text-[#6b7685]">/100</span>
      </div>
      <div className="mt-3 space-y-1">
        {['bg-[#b3261e]', 'bg-[#b3261e]', 'bg-[#b3261e]', 'bg-[#94610a]'].map((c, i) => (
          <div key={i} className="flex items-center gap-1.5"><span className={`h-1.5 w-1.5 rounded-full ${c}`} /><span className="h-1 flex-1 rounded bg-[#e2e7ec]" /></div>
        ))}
      </div>
      <div className="absolute bottom-4 right-4 grid h-9 w-9 grid-cols-3 gap-[2px]">
        {[1, 0, 1, 0, 1, 1, 1, 1, 0].map((on, i) => (
          <span key={i} className={on ? 'bg-[#0e1621]' : 'bg-[#e2e7ec]'} />
        ))}
      </div>
    </div>
  );
}

function Founder() {
  const { t } = useLang();
  const f = t.founder;
  return (
    <section id="founder" aria-labelledby="founder-title" className={`${WRAP} pt-28 sm:pt-36`}>
      <div className="relative overflow-hidden rounded-[24px] border border-rule bg-sheet">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-[radial-gradient(70%_120%_at_100%_0%,rgba(140,82,255,0.28),transparent_60%),radial-gradient(55%_90%_at_0%_100%,rgba(0,214,200,0.14),transparent_65%)]"
        />
        <div className="relative grid gap-10 px-6 py-14 sm:px-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,22rem)] lg:gap-16 lg:py-20">
          <div className="max-w-[40rem]">
            <h2 id="founder-title" className={H2}>{f.title}</h2>
            <div className={`mt-6 space-y-4 ${BODY}`}>
              <p>{f.p1(f.name, f.city)}</p>
              <p>{f.p2}</p>
            </div>
          </div>
          <div className="flex flex-col justify-end gap-3 lg:pb-1">
            <a href={SITE.linkedin} target="_blank" rel="noopener" className="btn btn-primary h-12">{f.linkedin}</a>
            {SITE.email && (
              <a href={`mailto:${SITE.email}?subject=Quantum%20Vault`} className="btn btn-quiet h-12">{f.email(SITE.email)}</a>
            )}
            <a href={SITE.github} target="_blank" rel="noopener" className="btn btn-quiet h-12">{f.github}</a>
            <div className="mt-3"><Endorsement onDark label={t.endorsement} /></div>
          </div>
        </div>
      </div>
    </section>
  );
}

function Limits() {
  const { t } = useLang();
  const l = t.limits;
  return (
    <section aria-labelledby="limits-title" className={`${WRAP} py-28 sm:py-32`}>
      <h2 id="limits-title" className="text-[clamp(1.5rem,2.6vw,2rem)] font-semibold tracking-[-0.025em] text-ink">{l.title}</h2>
      <div className="mt-8 grid gap-10 sm:grid-cols-2">
        <List title={l.canTitle} items={l.can} tone="text-safe" mark="+" />
        <List title={l.cannotTitle} items={l.cannot} tone="text-ink-3" mark="–" />
      </div>
    </section>
  );
}

function List({ title, items, tone, mark }: { title: string; items: string[]; tone: string; mark: string }) {
  return (
    <div>
      <h3 className="border-b border-ink/40 pb-2 text-[1.0625rem] font-semibold text-ink">{title}</h3>
      <ul>
        {items.map((i) => (
          <li key={i} className="flex gap-3 border-b border-rule py-3.5 text-[1.0625rem] leading-snug text-ink-2">
            <span aria-hidden="true" className={`w-3 shrink-0 font-semibold ${tone}`}>{mark}</span>
            {i}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Footer() {
  const { t } = useLang();
  const f = t.footer;
  return (
    <footer className="border-t border-rule">
      <div className={`${WRAP} flex flex-col gap-4 py-9 text-[0.875rem] leading-relaxed text-ink-3 sm:flex-row sm:items-center sm:justify-between`}>
        <p>
          {f.built(t.founder.name, t.founder.city)}{' '}
          <a href="https://deltasense.net" className="underline underline-offset-2 hover:text-ink">DeltaSense</a>. {f.notAffiliated}
          <br />
          {f.modelA}{' '}
          <a href="https://sketchfab.com/3d-models/bank-vault-door-66ed0c4af0284ed09363a4c35ee7ba3d" className="underline underline-offset-2 hover:text-ink">CommonSpence</a>
          {f.modelB}
        </p>
        <nav aria-label="Footer" className="flex gap-5">
          <a href={SITE.github} className="hover:text-ink">{f.source}</a>
          <Link href="/login" className="hover:text-ink">{f.signIn}</Link>
          <a href={SITE.linkedin} className="hover:text-ink">{f.linkedin}</a>
        </nav>
      </div>
    </footer>
  );
}
