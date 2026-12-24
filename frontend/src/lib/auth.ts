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

  me: async (): Promise<AuthSession> => {
    const { data } = await api.get<AuthSession>('/api/auth/me')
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
