const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';

/** Report URLs are either signed storage URLs or API-relative `/report/...` paths. */
export function resolveReportUrl(url: string): string {
  return /^https?:\/\//.test(url) ? url : `${API_BASE}${url.startsWith('/') ? '' : '/'}${url}`;
}
