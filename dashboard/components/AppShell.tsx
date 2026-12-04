import ProtectedRoute from '@/components/ProtectedRoute';
import SiteHeader from '@/components/SiteHeader';

/** Layout for signed-in (or guest) product pages. */
export default function AppShell({ children }: { children: React.ReactNode }) {
  return (
    <ProtectedRoute>
      <div className="flex min-h-screen flex-col">
        <SiteHeader variant="app" />
        <main id="main" className="mx-auto w-full max-w-[76rem] flex-1 px-5 pb-24 pt-10 sm:px-8 sm:pt-14">
          {children}
        </main>
      </div>
    </ProtectedRoute>
  );
}
