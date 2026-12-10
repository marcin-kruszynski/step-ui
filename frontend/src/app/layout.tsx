import type { Metadata } from 'next'
import Footer from './footer'
import { NavigationGuardProvider } from '@/lib/navigation-guard'
import './globals.css'
import { Toaster } from 'react-hot-toast'
import Navigation from './navigation'
import { AuthProvider } from '@/contexts/AuthContext'
import { AuthGate } from '@/components/auth/AuthGate'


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
    <html lang="en">
      <body className="font-sans flex min-h-screen flex-col">
        <NavigationGuardProvider>
        <AuthProvider>
          <AuthGate>
            <Navigation />
            {children}
            <Footer />
            <Toaster position="top-right" />
          </AuthGate>
        </AuthProvider>
        </NavigationGuardProvider>
      </body>
    </html>
  )
}
