'use client'

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  useRef,
  type ReactNode,
} from 'react'
import axios from 'axios'
import { authApi, type AdminUser } from '@/lib/auth'
import api from '@/lib/api'

function announceSessionChange() {
  if (typeof BroadcastChannel === 'undefined') return
  const channel = new BroadcastChannel('step-ui-session')
  channel.postMessage('changed')
  channel.close()
}

type AuthStatus =
  | 'loading'
  | 'authenticated'
  | 'unauthenticated'
  | 'sso-unavailable'
  | 'error'

function verificationUnavailable(error: unknown) {
  return axios.isAxiosError(error) && error.response?.status === 503 &&
    error.response.data?.code === 'sso_unavailable'
}

interface AuthContextValue {
  signingMask: 'checking' | 'paused' | null
  watchSigning: () => () => void
  verifySigning: (scope?: string, session?: string) => Promise<boolean>
  status: AuthStatus
  admin: AdminUser | null
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
  refresh: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading')
  const [admin, setAdmin] = useState<AdminUser | null>(null)

  const [signingMask, setSigningMask] = useState<AuthContextValue['signingMask']>(null)
  const signing = useRef(false)
  const revision = useRef(0)
  const watchSigning = useCallback(() => {
    signing.current = true
    return () => {
      signing.current = false
      revision.current++
      setSigningMask(null)
    }
  }, [])

  // Keep the form mounted behind an inert boundary until identity is known.
  // A renewed session can recover files, but cannot authorize a prior decision.
  const verifySigning = useCallback(async (scope?: string, marker?: string) => {
    if (!signing.current) return false
    const version = ++revision.current
    setSigningMask('checking')
    try {
      const current = await authApi.me(version)
      if (version !== revision.current) return false
      if (!current.authenticated || !current.admin || (current.admin.role === 'admin' &&
        (!current.operation_scope || !current.operation_session))) throw new Error('Invalid session')
      setAdmin(current.admin)
      setSigningMask(null)
      return current.admin.role === 'admin' && !!marker && current.operation_session === marker &&
        !!scope && current.operation_scope === scope
    } catch (error) {
      if (version !== revision.current) return false
      if (axios.isAxiosError(error) && error.response?.status === 401) {
        setAdmin(null)
        setStatus('unauthenticated')
      } else {
        setSigningMask('paused')
      }
      return false
    }
  }, [])

  const refresh = useCallback(async () => {
    setStatus('loading')
    setAdmin(null)

    try {
      const session = await authApi.me()
      setAdmin(session.admin)
      setStatus('authenticated')
    } catch (error) {
      setAdmin(null)

      if (verificationUnavailable(error)) {
        setStatus('sso-unavailable')
      } else if (axios.isAxiosError(error) && error.response?.status === 401) {
        setStatus('unauthenticated')
      } else {
        setStatus('error')
      }
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    // Respond to actual use, never to an idle tab's timer. The server
    // enforces freshness even when the browser sends no activity signals.
    if (admin?.auth_source !== 'oidc' || status !== 'authenticated') return
    let last = Date.now()
    let stopped = false
    const active = () => {
      if (document.hidden || Date.now() - last < 30_000) return
      last = Date.now()
      if (signing.current) {
        void verifySigning()
        return
      }
      void authApi.me().catch(error => {
        if (!stopped && axios.isAxiosError(error) && error.response?.status === 401) {
          setAdmin(null)
          setStatus('unauthenticated')
        }
      })
    }
    window.addEventListener('pointerdown', active)
    window.addEventListener('keydown', active)
    return () => {
      stopped = true
      window.removeEventListener('pointerdown', active)
      window.removeEventListener('keydown', active)
    }
  }, [admin?.auth_source, status, verifySigning])

  useEffect(() => {
    // A check can reduce the role on any response, including a 403.
    const reflectRole = (role: unknown) => {
      if (role === 'viewer') {
        if (signing.current) {
          // A role header alone cannot identify the new viewer. Drop the
          // signing page immediately and reload the complete identity.
          revision.current++
          void refresh()
          return
        }
        setAdmin(user => user?.auth_source === 'oidc' && user.role === 'admin' ? { ...user, role: 'viewer' } : user)
      }
    }
    // Interceptors run before verifySigning can discard a superseded check.
    const staleCheck = (config?: { url?: string, signingRevision?: number }) =>
      config?.url === '/api/auth/me' && config.signingRevision !== undefined &&
      config.signingRevision !== revision.current
    const interceptor = api.interceptors.response.use(
      response => {
        if (staleCheck(response.config)) return response
        // A verified /me response already carries the complete viewer identity.
        // Apply it in verifySigning under the same revision check as any account change.
        if (!signing.current || response.config?.url !== '/api/auth/me' || response.data?.admin?.role !== 'viewer') {
          reflectRole(response.headers['x-step-ui-role'])
        }
        return response
      },
      error => {
        if (staleCheck(error.config)) return Promise.reject(error)
        if (verificationUnavailable(error) && signing.current) {
          revision.current++
          setSigningMask('paused')
        } else if (verificationUnavailable(error)) {
          setAdmin(null)
          setStatus('sso-unavailable')
        } else if (axios.isAxiosError(error)) {
          reflectRole(error.response?.headers?.['x-step-ui-role'])
        }
        if (
          axios.isAxiosError(error) &&
          error.response?.status === 401 &&
          !error.config?.url?.includes('/api/auth/login') &&
          (signing.current || !error.config?.url?.includes('/api/auth/me'))
        ) {
          revision.current++
          setAdmin(null)
          setStatus('unauthenticated')
        }

        return Promise.reject(error)
      }
    )

    return () => {
      api.interceptors.response.eject(interceptor)
    }
  }, [refresh])

  useEffect(() => {
    if (typeof BroadcastChannel === 'undefined') return
    const channel = new BroadcastChannel('step-ui-session')
    channel.onmessage = () => {
      if (signing.current) void verifySigning()
      else void refresh()
    }
    return () => channel.close()
  }, [refresh, verifySigning])

  const login = useCallback(async (username: string, password: string) => {
    await authApi.login(username, password)
    announceSessionChange()

    setStatus('loading')
    setAdmin(null)

    try {
      const session = await authApi.me()

      if (!session.authenticated || !session.admin) {
        throw new Error('Session verification failed')
      }

      setAdmin(session.admin)
      setStatus('authenticated')
    } catch (error) {
      setAdmin(null)

      if (axios.isAxiosError(error) && error.response?.status === 401) {
        setStatus('unauthenticated')
      } else {
        setStatus('error')
      }

      throw error
    }
  }, [])

  const logout = useCallback(async () => {
    await authApi.logout()
    announceSessionChange()
    setAdmin(null)
    setStatus('unauthenticated')
  }, [])

  return (
    <AuthContext.Provider
      value={{
        signingMask, watchSigning, verifySigning,
        status,
        admin,
        login,
        logout,
        refresh,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext)

  if (!context) {
    throw new Error('useAuth must be used inside AuthProvider')
  }

  return context
}
