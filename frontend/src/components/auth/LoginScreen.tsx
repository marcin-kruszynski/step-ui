'use client'

import { useEffect, useState, type FormEvent } from 'react'
import Brand from '@/components/Brand'
import ThemeToggle from '@/components/ThemeToggle'
import { Fingerprint, ArrowRight } from 'lucide-react'
import axios from 'axios'
import { useAuth } from '@/contexts/AuthContext'

import { accountsApi, publicApiEndpoint, type AuthConfig } from '@/lib/api'

const SSO_ERROR_MESSAGES: Record<string, string> = {
  sso_unavailable: "Couldn't reach the identity provider. Try again, or sign in with a local account below.",
  refresh_required: 'SSO setup is incomplete. Ask your administrator to enable the refresh token grant for this client and check the required scopes and consent in Single Sign-On settings. No session was started.',
  access_denied: 'The identity provider refused the sign-in (you may not be allowed to use this application).',
  not_authorized: "You signed in, but you're not in a group that's allowed to use step-ui. Ask an admin to add you.",
  groups_missing: 'Your identity provider did not send group membership. Previous Step UI sessions ended. Ask an admin to check your groups.',
  groups_invalid: 'Your identity provider sent invalid group data. Previous Step UI sessions ended. Ask an admin to check the SSO mapping.',
  username_conflict: 'Your SSO username matches an existing step-ui account, so it was not signed in. Ask an admin.',
  state_mismatch: 'That sign-in attempt could not be verified. Please try again.',
  state_expired: 'That sign-in attempt expired. Please try again.',
  too_many_attempts: 'Too many sign-ins in progress. Wait a minute and try again.',
  sso_failed: 'Single sign-on failed. Please try again.',
  server_error: 'Single sign-on failed because of a server error. Please try again.',
}

export function LoginScreen() {
  const { login } = useAuth()

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [sso, setSSO] = useState<AuthConfig | null>(null)
  const [loginURL, setLoginURL] = useState('')
  useEffect(() => {
    const code = new URLSearchParams(location.search).get('sso_error')
    if (code) setError(Object.prototype.hasOwnProperty.call(SSO_ERROR_MESSAGES, code) ? SSO_ERROR_MESSAGES[code] : SSO_ERROR_MESSAGES.sso_failed)
    Promise.all([accountsApi.config(), publicApiEndpoint('/api/auth/oidc/login')])
      .then(([config, url]) => { setSSO(config); setLoginURL(url) }).catch(() => {})
  }, [])

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()

    if (submitting) return

    setSubmitting(true)
    setError(null)

    try {
      await login(username.trim(), password)
    } catch (err) {
      if (axios.isAxiosError(err)) {
        switch (err.response?.status) {
          case 401:
            setError('Invalid username or password.')
            break
          case 429:
            setError('Too many login attempts. Please wait before trying again.')
            break
          default:
            setError('Unable to sign in. Please try again.')
        }
      } else {
        setError('Unable to sign in. Please try again.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="login-page">
      <header className="login-header"><Brand /><ThemeToggle /></header>
      <div className="login-card">
        <div className="login-art" aria-hidden="true"><div className="print-ring"><Fingerprint /></div></div>
        <div className="login-form">
          <h1 className="mb-3">Sign in</h1>
        {sso?.oidc_enabled && loginURL && <a href={loginURL} className="mb-3 block rounded-lg bg-action p-3 text-center font-semibold text-white">
          Sign in with {sso.oidc_provider_name || 'SSO'}
        </a>}
        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label
              htmlFor="username"
              className="mb-2 block text-sm font-medium text-ink"
            >
              Username
            </label>

            <input
              id="username"
              name="username"
              type="text"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              required
              maxLength={128}
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              disabled={submitting}
              className="w-full"
            />
          </div>

          <div>
            <label
              htmlFor="password"
              className="mb-2 block text-sm font-medium text-ink"
            >
              Password
            </label>

            <input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={submitting}
              className="w-full"
            />
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-danger-line bg-danger-soft px-4 py-3 text-sm text-danger"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="flex items-center justify-center gap-2 w-full rounded-md bg-action px-4 py-3 font-semibold text-white hover:bg-action-hover disabled:opacity-50"
          >
            {submitting ? 'Signing in…' : 'Sign in'}<ArrowRight size={17} />
          </button>
        </form>

        </div>
      </div>
    </main>
  )
}
