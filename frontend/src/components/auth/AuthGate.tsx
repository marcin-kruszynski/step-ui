'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { type ReactNode } from 'react'
import { canAccessPage } from '@/lib/page-access'
import { useAuth } from '@/contexts/AuthContext'
import ThemeToggle from '@/components/ThemeToggle'
import { LoginScreen } from './LoginScreen'

export function AuthGate({ children }: { children: ReactNode }) {
  const { status, refresh, logout } = useAuth()

  if (status === 'loading') {
    return (
      <main
        role="status"
        className="flex min-h-screen items-center justify-center bg-canvas text-body"
      >
        <div className="text-center">
          <div className="mb-3 text-sm font-semibold text-brand">
            Step UI
          </div>
          <p>Checking session…</p>
        </div>
      </main>
    )
  }

  if (status === 'error' || status === 'sso-unavailable') {
    return (
      <main className="relative flex min-h-screen items-center justify-center bg-canvas px-4">
        <div className="absolute right-4 top-4"><ThemeToggle /></div>
        <div className="w-full max-w-md rounded-xl border border-line bg-surface p-8 text-center">
          <h1 className="text-xl font-semibold text-ink">
            Unable to verify session
          </h1>

          <p className="mt-3 text-sm text-body">
            {status === 'sso-unavailable'
              ? 'SSO verification is temporarily unavailable. Access is paused. Try again in 20 seconds. Your previous action will not be repeated.'
              : 'Step UI could not contact the authentication service. Check the connection and try again.'}
          </p>

          <button
            type="button"
            onClick={() => void refresh()}
            className="mt-6 rounded-lg bg-action px-6 py-3 font-semibold text-white transition hover:bg-action-hover"
          >
            Retry connection
          </button>
          {status === 'sso-unavailable' && (
            <button type="button" className="ml-4 text-sm text-brand hover:underline" onClick={() => void logout().catch(() => refresh())}>
              Sign out
            </button>
          )}
        </div>
      </main>
    )
  }

  if (status === 'unauthenticated') {
    return <LoginScreen />
  }

  if (status !== 'authenticated') {
    return null
  }

  return <>{children}</>
}

export function CertificateAccess({ children }: { children: ReactNode }) {
  const { admin } = useAuth()
  const pathname = usePathname()
  if (!canAccessPage(pathname, admin?.role)) {
    return <section className="mx-auto max-w-lg p-8"><h1 className="text-xl font-semibold">Administrator access required</h1>
      <p className="my-4">Your account can view certificates and expiry alerts.</p><Link className="text-brand" href="/">Back to dashboard</Link></section>
  }
  return <>{children}</>
}
