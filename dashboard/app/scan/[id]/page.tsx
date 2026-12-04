'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useEffect, useMemo, useState } from 'react';
import HandshakeSpecimen from '@/components/HandshakeSpecimen';
import { getPlaybook, getScan, type Finding, type MigrationPhase, type PlaybookData, type ScanDetail } from '@/lib/api';
import { SAMA_CONTROLS, VERDICT, bandOf, countVerdicts, formatDate, roleOf, verdictOf } from '@/lib/crypto';
import { resolveReportUrl } from '@/lib/report';

type Scan = ScanDetail & { scan_hash?: string };

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
const STACK_NAME: Record<string, string> = {
  T24: 'Temenos T24 Transact',
  FLEXCUBE: 'Oracle FLEXCUBE',
  IMAL: 'Azentio iMAL',
  UNKNOWN: 'Not identified',
};

export default function ScanReportPage() {
  const { id } = useParams<{ id: string }>();
  const [scan, setScan] = useState<Scan | null>(null);
  const [playbook, setPlaybook] = useState<PlaybookData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    getScan(id)
      .then((s) => setScan(s as Scan))
      .catch((e) =>
        setError(e?.response?.status === 404 || e?.response?.status === 403
          ? 'This report does not exist or belongs to another session.'
          : 'The report could not be loaded. Check your connection and reload.'),
      );
    getPlaybook(id).then(setPlaybook).catch(() => setPlaybook(null));
  }, [id]);

  if (error) {
    return (
      <div className="max-w-[36rem]">
        <h1 className="text-[1.75rem] font-semibold tracking-[-0.02em]">Report unavailable</h1>
        <p className="mt-2 text-ink-2">{error}</p>
        <Link href="/dashboard" className="btn btn-quiet mt-6">Back to my scans</Link>
      </div>
    );
  }
  if (!scan) return <ReportSkeleton />;

  const findings = [...(scan.findings ?? [])].sort(
    (a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9),
  );
  const counts = countVerdicts(findings);
  const band = bandOf(scan.risk_score);

  async function copyLink() {
    await navigator.clipboard.writeText(window.location.href);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <article className="animate-rise">
      {/* Masthead */}
      <header className="flex flex-wrap items-end justify-between gap-6 border-b border-ink pb-8">
        <div className="min-w-0">
          <p className="text-[0.9375rem] text-ink-3">Post-quantum readiness report, {formatDate(scan.scan_time)}</p>
          <h1 className="algo mt-2 break-all text-[clamp(1.875rem,5vw,3.25rem)] font-medium leading-[1.05] tracking-[-0.02em]">
            {scan.target}
          </h1>
        </div>
        <div className="flex flex-wrap gap-2">
          {scan.report_url && (
            <a href={resolveReportUrl(scan.report_url)} target="_blank" rel="noopener" className="btn btn-primary">
              Download PDF
            </a>
          )}
          <Link href={`/new-scan?target=${encodeURIComponent(scan.target)}`} className="btn btn-quiet">Scan again</Link>
          <button type="button" onClick={copyLink} className="btn btn-quiet" aria-live="polite">
            {copied ? 'Link copied' : 'Copy link'}
          </button>
        </div>
      </header>

      {/* Score */}
      <section aria-labelledby="score-title" className="grid gap-10 border-b border-rule py-10 lg:grid-cols-[minmax(0,22rem)_1fr] lg:gap-16">
        <div>
          <h2 id="score-title" className="text-[0.9375rem] text-ink-3">Readiness score</h2>
          <p className="mt-2 flex items-baseline gap-2">
            <span className="text-[5rem] font-semibold leading-none tracking-[-0.045em] tabular-nums">{scan.risk_score}</span>
            <span className="text-[1.25rem] text-ink-3">/100</span>
          </p>
          <p className={`mt-3 inline-block rounded-full px-3 py-1 text-[0.875rem] font-semibold ${VERDICT[band.verdict].wash} ${VERDICT[band.verdict].text}`}>
            {band.label}
          </p>
        </div>
        <div className="self-end">
          <ScoreScale score={scan.risk_score} />
          <dl className="mt-8 grid grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-4">
            <Stat label="Break under Shor" value={counts.breaks} tone="text-breaks" />
            <Stat label="Weakened by Grover" value={counts.weak} tone="text-weak" />
            <Stat label="Outdated" value={counts.outdated} tone="text-weak" />
            <Stat label="Quantum-safe" value={counts.safe} tone="text-safe" />
          </dl>
        </div>
      </section>

      {/* Handshake */}
      <Section id="handshake" title="The handshake, annotated" lede="One entry per algorithm the domain negotiates, with what a quantum computer does to it and what replaces it.">
        <div className="rounded-[10px] border border-rule bg-sheet px-5 py-8 sm:px-8">
          <HandshakeSpecimen findings={findings} runKey={scan.scan_id} />
        </div>
      </Section>

      {/* Findings */}
      <Section id="findings" title={`All findings (${findings.length})`} lede="Open a finding to see the remediation and the exact control language it affects.">
        <ul className="overflow-hidden rounded-[10px] border border-rule bg-sheet">
          {findings.map((f) => <FindingItem key={f.id} f={f} />)}
        </ul>
      </Section>

      {/* Controls */}
      <Section id="controls" title="SAMA controls affected" lede="Based on the public TLS surface only. Internal systems can add to this list.">
        <ControlTable findings={findings} />
      </Section>

      {/* Playbook */}
      <Section id="playbook" title="Migration plan" lede="Indicative phases for the detected core banking stack, scheduled along the critical path. Validate with your vendor before committing dates.">
        {playbook && playbook.phases?.length ? <Playbook pb={playbook} /> : (
          <p className="rounded-[8px] border border-rule bg-sheet p-6 text-ink-2">No migration plan was generated for this scan. Run it again to create one.</p>
        )}
      </Section>

      <footer className="mt-16 flex flex-wrap items-center justify-between gap-4 border-t border-rule pt-6 text-[0.875rem] text-ink-3">
        <p>Scope: the public TLS endpoint on port 443. Not a full cryptographic inventory.</p>
        {scan.scan_hash && (
          <Link href={`/verify/${scan.scan_hash}`} className="text-prussian underline underline-offset-2">
            Public verification page
          </Link>
        )}
      </footer>
    </article>
  );
}

function Section({ id, title, lede, children }: { id: string; title: string; lede: string; children: React.ReactNode }) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className="pt-14">
      <h2 id={`${id}-title`} className="text-[1.625rem] font-semibold tracking-[-0.025em]">{title}</h2>
      <p className="mt-1 max-w-[42rem] text-[1rem] text-ink-2">{lede}</p>
      <div className="mt-6">{children}</div>
    </section>
  );
}

function Stat({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div>
      <dt className="text-[0.875rem] text-ink-3">{label}</dt>
      <dd className={`mt-1 text-[2rem] font-semibold leading-none tabular-nums ${value ? tone : 'text-ink-3'}`}>{value}</dd>
    </div>
  );
}

/** Banded scale: the four exposure bands as segments, with a marker at the score. */
function ScoreScale({ score }: { score: number }) {
  const bands = [
    { from: 0, to: 50, cls: 'bg-breaks', label: 'High' },
    { from: 50, to: 70, cls: 'bg-weak', label: 'Elevated' },
    { from: 70, to: 85, cls: 'bg-[#c99a3c]', label: 'Moderate' },
    { from: 85, to: 100, cls: 'bg-safe', label: 'Low' },
  ];
  return (
    <div aria-hidden="true">
      <div className="relative flex h-2.5 gap-[3px]">
        {bands.map((b) => (
          <span key={b.label} className={`${b.cls} rounded-[2px] opacity-85`} style={{ width: `${b.to - b.from}%` }} />
        ))}
        <span className="absolute -top-2 h-[26px] w-[3px] -translate-x-1/2 rounded bg-ink ring-2 ring-paper" style={{ left: `${Math.max(1, Math.min(99, score))}%` }} />
      </div>
      <div className="mt-2 hidden text-[0.75rem] text-ink-3 sm:flex">
        {bands.map((b) => (
          <span key={b.label} style={{ width: `${b.to - b.from}%` }}>{b.label}</span>
        ))}
      </div>
    </div>
  );
}

function FindingItem({ f }: { f: Finding }) {
  const v = VERDICT[verdictOf(f)];
  return (
    <li className="border-b border-rule-2 last:border-0">
      <details className="group">
        <summary className="grid cursor-pointer list-none grid-cols-[auto_1fr_auto] items-center gap-4 px-5 py-4 hover:bg-white/[0.03] sm:grid-cols-[7.5rem_minmax(0,14rem)_1fr_auto] sm:px-6 [&::-webkit-details-marker]:hidden">
          <span className={`text-[0.875rem] font-semibold ${v.text}`}>{v.label}</span>
          <span className="algo truncate text-[1rem]">{f.algorithm}</span>
          <span className="hidden truncate text-[0.9375rem] text-ink-2 sm:block">
            {roleOf(f.category)}
            {f.replacement ? <> → <span className="algo text-ink">{f.replacement}</span></> : null}
          </span>
          <span aria-hidden="true" className="text-ink-3 transition-transform group-open:rotate-45">+</span>
        </summary>
        <div className="grid gap-6 border-t border-rule-2 bg-white/[0.025] px-5 py-6 text-[0.9375rem] leading-[1.6] sm:grid-cols-2 sm:px-6">
          <div>
            <h3 className="font-semibold">What we found</h3>
            <p className="mt-1 text-ink-2">{f.description}</p>
            <h3 className="mt-4 font-semibold">What to do</h3>
            <p className="mt-1 text-ink-2">{f.remediation}</p>
          </div>
          <div className="space-y-4">
            {f.sama_controls?.length > 0 && (
              <div>
                <h3 className="font-semibold">SAMA {f.sama_controls.join(', ')}</h3>
                <p className="mt-1 text-ink-2">{f.sama_violation_text}</p>
              </div>
            )}
            {f.nca_controls?.length > 0 && (
              <div>
                <h3 className="font-semibold">NCA ECC {f.nca_controls.join(', ')}</h3>
                <p className="mt-1 text-ink-2">{f.nca_violation_text}</p>
              </div>
            )}
          </div>
        </div>
      </details>
    </li>
  );
}

function ControlTable({ findings }: { findings: Finding[] }) {
  const affected = (id: string) =>
    findings.filter((f) => verdictOf(f) !== 'safe' && f.sama_controls?.includes(id)).map((f) => f.algorithm);
  return (
    <table className="w-full border-collapse text-left text-[0.9375rem]">
      <thead>
        <tr className="border-b border-ink text-[0.8125rem] text-ink-3">
          <th scope="col" className="py-2 pr-4 font-medium">Control</th>
          <th scope="col" className="py-2 pr-4 font-medium">Status</th>
          <th scope="col" className="hidden py-2 font-medium sm:table-cell">Caused by</th>
        </tr>
      </thead>
      <tbody>
        {SAMA_CONTROLS.map((c) => {
          const by = [...new Set(affected(c.id))];
          return (
            <tr key={c.id} className="border-b border-rule">
              <td className="py-3.5 pr-4">
                <span className="mr-3 inline-block w-11 tabular-nums text-ink-3">{c.id}</span>
                {c.title}
              </td>
              <td className={`py-3.5 pr-4 font-semibold ${by.length ? 'text-breaks' : 'text-safe'}`}>
                {by.length ? 'At risk' : 'No issue found'}
              </td>
              <td className="algo hidden py-3.5 text-[0.875rem] text-ink-2 sm:table-cell">{by.join(', ') || '—'}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function schedule(phases: MigrationPhase[]) {
  const byNum = new Map(phases.map((p) => [p.phase_number, p]));
  const start = new Map<number, number>();
  const startOf = (p: MigrationPhase): number => {
    if (start.has(p.phase_number)) return start.get(p.phase_number)!;
    const deps = (p.depends_on ?? []).map((d) => byNum.get(d)).filter(Boolean) as MigrationPhase[];
    const s = deps.length ? Math.max(...deps.map((d) => startOf(d) + d.estimated_weeks)) : 0;
    start.set(p.phase_number, s);
    return s;
  };
  phases.forEach(startOf);
  const total = Math.max(...phases.map((p) => start.get(p.phase_number)! + p.estimated_weeks));
  const critical = new Set<number>();
  const mark = (p: MigrationPhase) => {
    critical.add(p.phase_number);
    for (const d of p.depends_on ?? []) {
      const dp = byNum.get(d);
      if (dp && start.get(d)! + dp.estimated_weeks === start.get(p.phase_number)) mark(dp);
    }
  };
  phases.filter((p) => start.get(p.phase_number)! + p.estimated_weeks === total).forEach(mark);
  return { start, total, critical };
}

function Playbook({ pb }: { pb: PlaybookData }) {
  const phases = useMemo(() => [...pb.phases].sort((a, b) => a.phase_number - b.phase_number), [pb.phases]);
  const { start, total, critical } = useMemo(() => schedule(phases), [phases]);
  return (
    <div>
      <dl className="mb-6 flex flex-wrap gap-x-10 gap-y-3 text-[0.9375rem]">
        <div>
          <dt className="text-ink-3">Core banking stack</dt>
          <dd className="font-semibold">{STACK_NAME[pb.detected_stack?.toUpperCase()] ?? pb.detected_stack}</dd>
        </div>
        <div>
          <dt className="text-ink-3">Detection confidence</dt>
          <dd className="font-semibold capitalize">{pb.stack_confidence?.toLowerCase()}</dd>
        </div>
        <div>
          <dt className="text-ink-3">Critical path</dt>
          <dd className="font-semibold tabular-nums">{total} weeks</dd>
        </div>
      </dl>
      <ol className="overflow-hidden rounded-[10px] border border-rule bg-sheet">
        {phases.map((p) => {
          const s = start.get(p.phase_number) ?? 0;
          const crit = critical.has(p.phase_number);
          return (
            <li key={p.phase_number} className="border-b border-rule-2 last:border-0">
              <details className="group">
                <summary className="grid cursor-pointer list-none gap-3 px-5 py-4 hover:bg-white/[0.03] sm:grid-cols-[minmax(0,20rem)_1fr_auto] sm:items-center sm:gap-6 sm:px-6 [&::-webkit-details-marker]:hidden">
                  <span className="min-w-0">
                    <span className="mr-2 tabular-nums text-ink-3">{p.phase_number}.</span>
                    <span className="font-semibold">{p.name}</span>
                    <span className="block truncate text-[0.875rem] text-ink-3">{p.target_component}</span>
                  </span>
                  <span className="relative h-4 rounded-[3px] bg-rule-2" aria-hidden="true">
                    <span
                      className={`absolute inset-y-0 rounded-[3px] ${crit ? 'bg-gradient-to-r from-q-violet to-q-magenta' : 'bg-[#2e3670]'}`}
                      style={{ left: `${(s / total) * 100}%`, width: `${Math.max(2, (p.estimated_weeks / total) * 100)}%` }}
                    />
                  </span>
                  <span className="text-[0.875rem] tabular-nums text-ink-2">
                    Weeks {s + 1}–{s + p.estimated_weeks}
                    {p.downtime_required && <span className="ml-2 text-weak">Downtime</span>}
                  </span>
                </summary>
                <div className="grid gap-6 border-t border-rule-2 bg-white/[0.025] px-5 py-6 text-[0.9375rem] leading-[1.6] sm:grid-cols-[minmax(0,1fr)_minmax(0,18rem)] sm:px-6">
                  <div>
                    <p className="text-ink-2">{p.description}</p>
                    <h3 className="mt-4 font-semibold">Actions</h3>
                    <ul className="mt-2 list-disc space-y-1 pl-5 text-ink-2">
                      {p.actions.map((a) => <li key={a}>{a}</li>)}
                    </ul>
                  </div>
                  <dl className="space-y-3 text-[0.875rem]">
                    <div><dt className="text-ink-3">Effort and risk</dt><dd className="capitalize">{p.effort?.toLowerCase()} effort, {p.risk?.toLowerCase()} risk</dd></div>
                    {p.algorithms_addressed?.length > 0 && (
                      <div><dt className="text-ink-3">Replaces</dt><dd className="algo">{p.algorithms_addressed.join(', ')}</dd></div>
                    )}
                    {p.sama_controls?.length > 0 && (
                      <div><dt className="text-ink-3">SAMA controls</dt><dd className="tabular-nums">{p.sama_controls.join(', ')}</dd></div>
                    )}
                    {p.rollback_procedure && (
                      <div><dt className="text-ink-3">Rollback</dt><dd className="text-ink-2">{p.rollback_procedure}</dd></div>
                    )}
                  </dl>
                </div>
              </details>
            </li>
          );
        })}
      </ol>
      <p className="mt-3 flex items-center gap-4 text-[0.8125rem] text-ink-3">
        <span className="inline-flex items-center gap-1.5"><span className="h-2 w-3 rounded-sm bg-gradient-to-r from-q-violet to-q-magenta" />Critical path</span>
        <span className="inline-flex items-center gap-1.5"><span className="h-2 w-3 rounded-sm bg-[#2e3670]" />Runs in parallel</span>
      </p>
    </div>
  );
}

function ReportSkeleton() {
  return (
    <div className="animate-pulse" aria-label="Loading report" role="status">
      <div className="h-4 w-64 rounded bg-rule-2" />
      <div className="mt-4 h-12 w-96 max-w-full rounded bg-rule-2" />
      <div className="mt-10 h-px bg-rule" />
      <div className="mt-10 h-24 w-48 rounded bg-rule-2" />
      <div className="mt-10 h-48 rounded-[10px] bg-rule-2" />
    </div>
  );
}
