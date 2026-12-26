import BuildWarning from './build-warning'
import type { Metadata } from 'next'
import Footer from './footer'
import { NavigationGuardProvider } from '@/lib/navigation-guard'
import './globals.css'
import { themeBootstrap } from '@/lib/theme'
import { Toaster } from 'react-hot-toast'
import Navigation from './navigation'
import { AuthProvider } from '@/contexts/AuthContext'
import { AuthGate, CertificateAccess } from '@/components/auth/AuthGate'

export const metadata: Metadata = {
  title: 'Step-CA Web UI',
  description: 'Web interface for Step-CA certificate management',
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <meta name="color-scheme" content="light dark" />
        <script dangerouslySetInnerHTML={{ __html: themeBootstrap }} />
      </head>
      <body className="font-sans flex min-h-screen flex-col">
        <NavigationGuardProvider>
          <AuthProvider>
            <AuthGate>
              <Navigation>
                <div className="workspace">
                  <BuildWarning />
                  <main id="content" tabIndex={-1}><CertificateAccess>{children}</CertificateAccess></main>
                  <Footer />
                </div>
              </Navigation>
              <Toaster position="top-right" toastOptions={{ style: { background: "var(--surface)", color: "var(--ink)", border: "1px solid var(--line)" } }} />
            </AuthGate>
          </AuthProvider>
        </NavigationGuardProvider>
      </body>
    </html>
  )
}
