import type { Metadata, Viewport } from 'next';
import { Martian_Mono, Familjen_Grotesk, IBM_Plex_Sans_Arabic } from 'next/font/google';
import './globals.css';
import { AuthProvider } from '@/lib/auth';
import { LangProvider, LANG_BOOT } from '@/lib/i18n';
import { SITE } from '@/lib/site';

const familjen = Familjen_Grotesk({
  variable: '--font-familjen',
  subsets: ['latin'],
  display: 'swap',
});
const arabic = IBM_Plex_Sans_Arabic({
  variable: '--font-arabic',
  subsets: ['arabic'],
  weight: ['400', '500', '600', '700'],
  display: 'swap',
});
const martian = Martian_Mono({
  variable: '--font-martian',
  subsets: ['latin'],
  display: 'swap',
  axes: ['wdth'],
});

export const metadata: Metadata = {
  metadataBase: new URL(SITE.url),
  title: {
    default: 'Quantum Vault: check which encryption a quantum computer will break',
    template: '%s · Quantum Vault',
  },
  description:
    'Scan any domain and see which parts of its encryption a quantum computer will break, with the controls at risk and a migration plan to NIST post-quantum standards.',
  openGraph: {
    type: 'website',
    url: SITE.url,
    siteName: 'Quantum Vault',
    title: 'Your encryption has an expiry date',
    description:
      'A free post-quantum readiness scan for any website. See what breaks, what replaces it, and the order to do it in.',
  },
  twitter: { card: 'summary_large_image' },
};

export const viewport: Viewport = { themeColor: '#05071a' };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" dir="ltr" suppressHydrationWarning className={`${familjen.variable} ${arabic.variable} ${martian.variable} h-full`}>
      <head>
        <script dangerouslySetInnerHTML={{ __html: LANG_BOOT }} />
      </head>
      <body className="min-h-full flex flex-col">
        <LangProvider>
          <AuthProvider>{children}</AuthProvider>
        </LangProvider>
      </body>
    </html>
  );
}
