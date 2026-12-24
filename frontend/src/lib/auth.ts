import type { AxiosRequestConfig } from 'axios'
import api, { type AuthSource, type Role } from './api'

export interface AdminUser {
  operation_scope?: string
  operation_session?: string
  role: Role
  auth_source: AuthSource
  id: number
  username: string
}

export interface AuthSession {
  authenticated: boolean
  operation_scope?: string
  operation_session?: string
  admin: AdminUser
}

export const authApi = {
  login: async (
    username: string,
    password: string,
  ): Promise<{ authenticated: boolean }> => {
    const response = await api.post('/api/auth/login', {
      username,
      password,
    })

    return response.data
  },

  me: async (signingRevision?: number): Promise<AuthSession> => {
    // Axios metadata only. Never send the local revision to the API.
    const config: AxiosRequestConfig & { signingRevision?: number } = { signingRevision }
    const { data } = await api.get<AuthSession>('/api/auth/me', config)
    return { ...data, admin: { ...data.admin, operation_scope: data.operation_scope, operation_session: data.operation_session } }
  },

  changePassword: async (currentPassword: string, newPassword: string): Promise<void> => {
    await api.post('/api/auth/change-password', {
      current_password: currentPassword,
      new_password: newPassword,
    })
  },

  logout: async (): Promise<void> => {
    await api.post('/api/auth/logout')
  },
}
