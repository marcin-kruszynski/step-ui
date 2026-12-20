'use client'

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react'
import axios from 'axios'
import { authApi, type AdminUser } from '@/lib/auth'
import api from '@/lib/api'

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
  }, [admin?.auth_source, status])

  useEffect(() => {
    // A check can reduce the role on any response, including a 403.
    const reflectRole = (role: unknown) => {
      if (role === 'viewer') {
        setAdmin(user => user?.auth_source === 'oidc' && user.role === 'admin' ? { ...user, role: 'viewer' } : user)
      }
    }
    const interceptor = api.interceptors.response.use(
      response => {
        reflectRole(response.headers['x-step-ui-role'])
        return response
      },
      error => {
        if (verificationUnavailable(error)) {
          setAdmin(null)
          setStatus('sso-unavailable')
        } else if (axios.isAxiosError(error)) {
          reflectRole(error.response?.headers?.['x-step-ui-role'])
        }
        if (
          axios.isAxiosError(error) &&
          error.response?.status === 401 &&
          !error.config?.url?.includes('/api/auth/login') &&
          !error.config?.url?.includes('/api/auth/me')
        ) {
          setAdmin(null)
          setStatus('unauthenticated')
        }

        return Promise.reject(error)
      }
    )

    return () => {
      api.interceptors.response.eject(interceptor)
    }
  }, [])

  const login = useCallback(async (username: string, password: string) => {
    await authApi.login(username, password)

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
    setAdmin(null)
    setStatus('unauthenticated')
  }, [])

  return (
    <AuthContext.Provider
      value={{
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
