/** Official DeltaSense mark (three bars at 120°), copied from deltasense.net's Logo.tsx. */
export default function DeltaSenseMark({ size = 16, onDark = false }: { size?: number; onDark?: boolean }) {
  return (
    <svg width={size} height={Math.round((size * 81) / 92)} viewBox="4 3 92 81" aria-hidden="true">
      <path d="M60.39 24 L93.3 81 L75.98 81 L51.73 39 Z" fill={onDark ? '#E8EFEA' : '#0B2A26'} />
      <path d="M72.52 81 L6.7 81 L15.36 66 L63.86 66 Z" fill={onDark ? '#8CC7BA' : '#2E7D6E'} />
      <path d="M17.09 63 L50 6 L58.66 21 L34.41 63 Z" fill="#F5C400" />
    </svg>
  );
}

/** "A DeltaSense venture" endorsement lockup. */
export function Endorsement({ onDark = false, label = 'A DeltaSense venture' }: { onDark?: boolean; label?: string }) {
  return (
    <a
      href="https://deltasense.net"
      target="_blank"
      rel="noopener"
      className={`inline-flex items-center gap-1.5 text-[0.8125rem] ${onDark ? 'text-ink-3 hover:text-white' : 'text-ink-3 hover:text-ink'}`}
    >
      <DeltaSenseMark size={14} onDark={onDark} />
      <span>{label}</span>
    </a>
  );
}
