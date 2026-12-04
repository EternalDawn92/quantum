'use client';

import type { Finding } from '@/lib/api';
import { VERDICT, handshakeTokens, verdictOf } from '@/lib/crypto';
import { useLang } from '@/lib/i18n';

/**
 * The signature element: a TLS handshake set as large type, each algorithm
 * annotated like a technical drawing with what it does, whether a quantum
 * computer breaks it, and what replaces it.
 *
 * `runKey` changes when new results arrive, replaying the underline draw.
 */
export default function HandshakeSpecimen({
  findings,
  runKey,
}: {
  findings: Finding[];
  runKey: string;
}) {
  const { t } = useLang();
  const tokens = handshakeTokens(findings);

  return (
    <ol
      key={runKey}
      // Balanced rows on desktop: up to 5 in one row, otherwise split evenly (6 → 3 + 3).
      style={{ ['--cols' as string]: tokens.length <= 5 ? tokens.length : Math.ceil(tokens.length / 2) }}
      className="grid grid-cols-2 gap-x-6 gap-y-10 sm:grid-cols-3 sm:gap-x-8 lg:grid-cols-[repeat(var(--cols),minmax(0,1fr))]"
      aria-label={t.specimen.listLabel}
    >
      {tokens.map((f, i) => {
        const v = verdictOf(f);
        const meta = VERDICT[v];
        const words = t.verdict[v];
        return (
          <li key={f.id + f.algorithm} className="min-w-0 animate-rise" style={{ animationDelay: `${i * 70}ms` }}>
            <p className="text-[0.8125rem] text-ink-3">{t.role[f.category] ?? t.role.other}</p>
            <p className="algo mt-1 whitespace-nowrap text-[clamp(1.125rem,1.6vw,1.625rem)] leading-tight font-medium text-ink">
              {f.algorithm}
            </p>
            <div className="relative mt-3 h-[3px] bg-rule-2">
              <span
                className={`verdict-line absolute inset-0 ${meta.line}`}
                style={{ animationDelay: `${250 + i * 110}ms` }}
              />
            </div>
            <p className={`mt-3 text-[0.9375rem] font-semibold ${meta.text}`}>{words.label}</p>
            <p className="mt-1 text-[0.875rem] leading-snug text-ink-2">{words.why}</p>
            {f.replacement ? (
              <p className="mt-3 text-[0.875rem] text-ink-2">
                {t.specimen.replaceWith} <span className="algo whitespace-nowrap text-ink">{f.replacement}</span>
              </p>
            ) : (
              <p className="mt-3 text-[0.875rem] text-ink-3">{t.roleHint[f.category] ?? ''}</p>
            )}
          </li>
        );
      })}
    </ol>
  );
}
