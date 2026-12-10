'use client'

import { useEffect, useState, type FormEvent } from 'react'
import axios from 'axios'
import { useAuth } from '@/contexts/AuthContext'

import { accountsApi, publicApiEndpoint, type AuthConfig } from '@/lib/api'

const SSO_ERROR_MESSAGES: Record<string, string> = {
  sso_unavailable: "Couldn't reach the identity provider. Try again, or sign in with a local account below.",
  access_denied: 'The identity provider refused the sign-in (you may not be allowed to use this application).',
  not_authorized: "You signed in, but you're not in a group that's allowed to use step-ui. Ask an admin to add you.",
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
    if (code) setError(SSO_ERROR_MESSAGES[code] || SSO_ERROR_MESSAGES.sso_failed)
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
    <main className="flex min-h-screen items-center justify-center bg-slate-950 px-4">
      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-slate-900 p-8 shadow-2xl">
        <div className="mb-8 text-center">
          <div className="mb-2 text-xs font-semibold uppercase tracking-[0.3em] text-sky-400">
            Certificate Authority
          </div>

          <h1 className="text-3xl font-bold text-white">
            Step UI
          </h1>

          <p className="mt-3 text-sm text-slate-400">
            Sign in to your account
          </p>
        </div>

        {sso?.oidc_enabled && loginURL && <a href={loginURL} className="mb-5 block rounded-lg bg-sky-700 p-3 text-center font-semibold text-white">
          Sign in with {sso.oidc_provider_name || 'SSO'}
        </a>}
        <form onSubmit={handleSubmit} className="space-y-5">
          <div>
            <label
              htmlFor="username"
              className="mb-2 block text-sm font-medium text-slate-200"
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
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-4 py-3 text-white outline-none transition focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 disabled:opacity-50"
            />
          </div>

          <div>
            <label
              htmlFor="password"
              className="mb-2 block text-sm font-medium text-slate-200"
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
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-4 py-3 text-white outline-none transition focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 disabled:opacity-50"
            />
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-red-900 bg-red-950/50 px-4 py-3 text-sm text-red-300"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-sky-600 px-4 py-3 font-semibold text-white transition hover:bg-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-400 focus:ring-offset-2 focus:ring-offset-slate-900 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>

        <p className="mt-8 text-center text-xs text-slate-500">
          Authorized accounts only
        </p>
      </div>
    </main>
  )
}
