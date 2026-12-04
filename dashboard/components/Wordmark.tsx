import Link from 'next/link';

/**
 * Mark: a key-ring whose shackle is cut. The gap is the point of the
 * product: today's keys have a break in them.
 */
export function Mark({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" strokeWidth="2.4" strokeDasharray="44 9.4" transform="rotate(-62 12 12)" />
      <circle cx="12" cy="12" r="2.6" fill="currentColor" />
    </svg>
  );
}

export default function Wordmark({ href = '/' }: { href?: string }) {
  return (
    <Link href={href} className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap text-ink" aria-label="Quantum Vault home">
      <Mark />
      <span className="text-[1.0625rem] font-semibold tracking-[-0.02em]">Quantum Vault</span>
    </Link>
  );
}
