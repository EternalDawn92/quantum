import type { Finding } from './api';

/** The four verdicts a finding can carry. Colour is reserved for these. */
export type Verdict = 'breaks' | 'weak' | 'outdated' | 'safe';

export const VERDICT: Record<
  Verdict,
  { label: string; why: string; text: string; line: string; wash: string }
> = {
  breaks: {
    label: 'Breaks',
    why: 'Shor’s algorithm recovers the private key.',
    text: 'text-breaks',
    line: 'bg-breaks',
    wash: 'bg-breaks-wash',
  },
  weak: {
    label: 'Weakened',
    why: 'Grover’s algorithm halves its effective strength.',
    text: 'text-weak',
    line: 'bg-weak',
    wash: 'bg-weak-wash',
  },
  outdated: {
    label: 'Outdated',
    why: 'A deprecated protocol, already weak without a quantum computer.',
    text: 'text-weak',
    line: 'bg-weak',
    wash: 'bg-weak-wash',
  },
  safe: {
    label: 'Quantum-safe',
    why: 'Holds up against known quantum attacks.',
    text: 'text-safe',
    line: 'bg-safe',
    wash: 'bg-safe-wash',
  },
};

export function verdictOf(f: Pick<Finding, 'severity'>): Verdict {
  switch (f.severity) {
    case 'CRITICAL':
      return 'breaks';
    case 'HIGH':
      return 'weak';
    case 'MEDIUM':
    case 'LOW':
      return 'outdated';
    default:
      return 'safe';
  }
}

const ROLE: Record<string, string> = {
  key_exchange: 'Key exchange',
  certificate: 'Certificate key',
  cipher_suite: 'Traffic cipher',
  tls_version: 'Protocol',
};

const ROLE_HINT: Record<string, string> = {
  key_exchange: 'Agrees the secret session key',
  certificate: 'Proves the server is who it says',
  cipher_suite: 'Encrypts every byte in transit',
  tls_version: 'The rules of the handshake',
};

export const roleOf = (category: string) => ROLE[category] ?? 'Algorithm';
export const roleHintOf = (category: string) => ROLE_HINT[category] ?? '';

const CATEGORY_ORDER = ['key_exchange', 'certificate', 'cipher_suite', 'tls_version'];

/**
 * Reduce a scan's findings to one token per distinct algorithm, in handshake
 * order (key exchange → certificate → cipher → protocol), at most `max`.
 */
export function handshakeTokens(findings: Finding[], max = 6): Finding[] {
  const seen = new Set<string>();
  const rank = (c: string) => {
    const i = CATEGORY_ORDER.indexOf(c);
    return i === -1 ? CATEGORY_ORDER.length : i;
  };
  return [...findings]
    .sort((a, b) => rank(a.category) - rank(b.category))
    .filter((f) => {
      const k = f.algorithm.toUpperCase();
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    })
    .slice(0, max);
}

/** Plain-language band for the 0–100 readiness score (higher is better). */
export function bandOf(score: number): { label: string; verdict: Verdict } {
  if (score < 50) return { label: 'High exposure', verdict: 'breaks' };
  if (score < 70) return { label: 'Elevated exposure', verdict: 'weak' };
  if (score < 85) return { label: 'Moderate exposure', verdict: 'outdated' };
  return { label: 'Low exposure', verdict: 'safe' };
}

/** Anonymised sample shown before a visitor runs their own scan. */
export const SAMPLE_FINDINGS: Finding[] = [
  sample('KEX-1', 'X25519', 'CRITICAL', 'key_exchange', 'ML-KEM-768'),
  sample('CERT-1', 'RSA-2048', 'CRITICAL', 'certificate', 'ML-DSA-65'),
  sample('KEX-2', 'P-256', 'CRITICAL', 'key_exchange', 'ML-KEM-768'),
  sample('CIPH-1', 'AES-128-GCM', 'HIGH', 'cipher_suite', 'AES-256-GCM'),
  sample('TLS-1', 'TLS 1.3', 'INFO', 'tls_version', undefined),
];

function sample(
  id: string,
  algorithm: string,
  severity: string,
  category: string,
  replacement?: string,
): Finding {
  return {
    id,
    algorithm,
    severity,
    category,
    replacement,
    description: '',
    remediation: '',
    sama_controls: [],
    nca_controls: [],
    sama_violation_text: '',
    nca_violation_text: '',
  };
}

export function formatDate(iso?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

/** SAMA Cybersecurity Framework controls the scan can speak to. */
export const SAMA_CONTROLS: { id: string; title: string }[] = [
  { id: '4.3.1', title: 'Cryptographic key management' },
  { id: '4.3.2', title: 'Encryption of data in transit' },
  { id: '4.3.3', title: 'Encryption of data at rest' },
  { id: '4.3.5', title: 'Certificate and PKI management' },
  { id: '2.1', title: 'Cybersecurity risk management' },
  { id: '5.1', title: 'Cryptographic asset monitoring' },
];

export function countVerdicts(findings: Finding[]): Record<Verdict, number> {
  const c: Record<Verdict, number> = { breaks: 0, weak: 0, outdated: 0, safe: 0 };
  for (const f of findings) c[verdictOf(f)] += 1;
  return c;
}
