// 2026-11-14: REV02 - Preserve production retention settings while adding authenticated historical PEM downloads.
// 2026-11-14: Add retained PEM availability and authenticated download API methods.
import axios from 'axios'

let cachedApiUrl: Promise<string> | undefined
function runtimeApiUrl(): Promise<string> {
  cachedApiUrl ??= fetch('/config', { cache: 'no-store' }).then(async response => {
    if (!response.ok) throw new Error('Cannot read API configuration')
    const { apiUrl } = await response.json()
    return apiUrl || '/'
  }).catch(error => {
    cachedApiUrl = undefined
    throw error
  })
  return cachedApiUrl
}

export async function publicApiEndpoint(path: string) {
  const base = new URL(await runtimeApiUrl(), window.location.origin)
  const prefix = base.pathname.endsWith('/') ? base.pathname.slice(0, -1) : base.pathname
  return new URL(prefix + path, base.origin).href
}

const api = axios.create({
  withCredentials: true,
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use(async config => {
  config.baseURL ??= await runtimeApiUrl()
  return config
})

export interface Certificate {
  serial_conflict?: boolean
  id: string
  cn: string
  sans: string[]
  not_after: string
  requested_validity_days?: number
  status: string
  owner: string
  serial_format?: 'decimal' | 'hex'
  expiry_ms?: number
  unmatched_filters?: ('owner' | 'service')[]
  inventory_owner?: string
  service?: string
  version?: number
  source?: 'step_ui' | 'unknown'
  last_observed_at?: string | null
  key_strategy: string
  key_delivery?: 'prepared' | 'failed'
  key_type: IssueRequest['key_type'] | ''
  created_at: string
  updated_at: string
  serial: string
  archived_at: string | null
  has_retained_certificate: boolean
  has_retained_chain: boolean
}

export interface IssueRequest {
  terminal_download?: boolean
  cn: string
  sans: string[]
  not_after_days: number
  key_type: 'ec-p384' | 'rsa-3072' | 'ec-p256' | 'rsa-2048' | 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87'
  format: 'pem' | 'pfx'
  pfx_password?: string
  retain_certificate?: boolean
}

export interface SignCSRRequest {
  csr_pem: string
  not_after_days: number
  retain_certificate?: boolean
}

export interface CertBundle {
  data: string
  filename: string
  mime_type: string
}

export interface UITLSStatus {
  host: string
  not_after: string
  days: number
  max_days?: number
  can_edit: boolean
  pending: boolean
  error?: string
}

export interface CASettings extends UpdateCASettingsRequest {
  ui_tls?: UITLSStatus
  max_validity_days?: number
  ca_url: string
  root_fingerprint: string
  acme_directories: string[]
}

export interface UpdateCASettingsRequest {
  default_key_type: IssueRequest['key_type']
  default_validity_days: number
  default_dns_suffix: string
  append_dns_suffix: boolean
  retain_certificates: boolean
}

// Download only authenticated public PEM artifacts; no private keys are retained.
const downloadRetainedPEM = async (id: string, kind: 'download' | 'chain', filename: string) => {
  const response = await api.get<Blob>(`/api/certs/${encodeURIComponent(id)}/${kind}`, {
    responseType: 'blob',
  })
  const url = window.URL.createObjectURL(response.data)
  try {
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    document.body.appendChild(link)
    try { link.click() } finally { document.body.removeChild(link) }
  } finally {
    window.URL.revokeObjectURL(url)
  }
}

export type Role = 'admin' | 'viewer'

// 'local' = username/password stored in step-ui. 'oidc' = signs in through
// the identity provider (e.g. Authentik); created automatically at first
// sign-in, no password here, role comes from identity-provider groups.
export type AuthSource = 'local' | 'oidc'

export interface UserAccount {
  id: number
  username: string
  role: Role | 'none'
  auth_source: AuthSource
  created_at: string
}

export interface AuthConfig {
  oidc_enabled: boolean
  oidc_provider_name: string
}

export interface SSOSettings {
  enabled: boolean
  check_seconds: number
  provider_name: string
  issuer_url: string
  client_id: string
  // Reading: 'set' | 'unset' | 'undecryptable'. Saving: a new secret, or '' to keep the current one.
  client_secret: string
  redirect_url: string
  admin_group: string
  viewer_group: string
  groups_claim: string
  username_claim: string
  scopes: string
  trust_ca_root: boolean
  extra_ca_pem: string
  active?: boolean
}

export interface SSOTestResult {
  message: string
  authorization_endpoint: string
  token_endpoint: string
  warnings: string[] | null
}

// Admin-only: SSO configuration on the Settings page.
export const ssoSettingsApi = {
  get: async (): Promise<SSOSettings> => (await api.get('/api/settings/sso')).data,
  save: async (s: SSOSettings): Promise<SSOSettings> => (await api.put('/api/settings/sso', s)).data,
  test: async (): Promise<SSOTestResult> => (await api.post('/api/settings/sso/test')).data,
}

export interface VersionInfo {
  version: string
  commit: string
  build_date: string
  go_version?: string
}

export interface FrontendSystemInfo {
  version: string
  commit: string
  build_date: string
  node_version: string
  next_version: string
}

export type OperationHeaders = { 'Idempotency-Key': string, 'X-Step-Session': string }

export const certificateApi = {
  operationStatus: async (headers: OperationHeaders) =>
    (await api.get('/api/operations/status', { headers })).data.operation,

  summary: async (): Promise<{ total: number; active: number; expired: number; expiring: number }> =>
    (await api.get('/api/certs/summary')).data,
  getVersion: async (): Promise<VersionInfo> => (await api.get('/api/version')).data,
  downloadRetainedCertificate: (id: string) => downloadRetainedPEM(id, 'download', 'certificate.crt'),
  downloadRetainedChain: (id: string) => downloadRetainedPEM(id, 'chain', 'certificate-chain.pem'),

  // Issue a new certificate
  issueCertificate: async (data: IssueRequest, headers: OperationHeaders) => {
    const response = await api.post('/api/certs/issue', data, { headers })
    return response.data
  },

  // Sign a CSR
  signCSR: async (data: SignCSRRequest, headers: OperationHeaders) => {
    const response = await api.post('/api/certs/sign-csr', data, { headers })
    return response.data
  },

  // List certificates
  listCertificates: async (params?: {
    limit?: number
    offset?: number
    status?: string
    q?: string
    owner?: string
    service?: string
    source?: string
    expires_in?: number
    sort?: string
    order?: 'asc' | 'desc'
  }, signal?: AbortSignal) => {
    const response = await api.get<{ certificates: Certificate[], total: number, has_more: boolean }>('/api/certs', { params, signal })
    return response.data
  },

  // 2026-10-24: List manually archived certificates
  listArchivedCertificates: async (params?: {
    limit?: number
    offset?: number
  }) => {
    const response = await api.get('/api/certs/archived', { params })
    return response.data
  },

  // 2026-10-24: Archive an expired or revoked certificate
  archiveCertificate: async (id: string) => {
    const response = await api.post(`/api/certs/${id}/archive`)
    return response.data
  },

  // 2026-10-24: Restore an archived certificate to inventory
  restoreCertificate: async (id: string) => {
    const response = await api.post(`/api/certs/${id}/restore`)
    return response.data
  },

  updateMetadata: async (id: string, data: { expected_admin_id: number, inventory_owner: string, service: string, version: number, filter_owner?: string, filter_service?: string }) => {
    const response = await api.put<{ certificate: Certificate }>(`/api/certs/${encodeURIComponent(id)}/metadata`, data, { timeout: 15000 })
    return response.data.certificate
  },

  // Get a specific certificate
  getCertificate: async (id: string, signal?: AbortSignal) => {
    const response = await api.get<{ certificate: Certificate }>(`/api/certs/${encodeURIComponent(id)}`, { signal })
    return response.data
  },

  // Renew a certificate
  renewCertificate: async (id: string, data: IssueRequest, headers: OperationHeaders) => {
    const response = await api.post(`/api/certs/${encodeURIComponent(id)}/renew`, data, { headers })
    return response.data
  },

  // Revoke a certificate
  revokeCertificate: async (id: string, marker: string) => {
    const bytes = crypto.getRandomValues(new Uint8Array(16))
    const key = 'ui.' + Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
    const response = await api.post(`/api/certs/${id}/revoke`, undefined, {
      headers: { 'Idempotency-Key': key, 'X-Step-Session': marker },
    })
    if (response.data?.operation && response.data.operation.state !== 'completed') throw new Error('Unconfirmed revocation')
    return response.data
  },

  // Get CA settings
  getCASettings: async () => {
    const response = await api.get<CASettings>('/api/settings/ca')
    return response.data
  },

  // Update CA UI preferences
  updateUITLS: async (days: number) => {
    const response = await api.put<UITLSStatus>('/api/settings/ui-tls', { days })
    return response.data
  },

  updateCASettings: async (data: UpdateCASettingsRequest) => {
    const response = await api.put<CASettings>('/api/settings/ca', data)
    return response.data
  },

  // Health check
  health: async () => {
    const response = await api.get('/health')
    return response.data
  },
}

export const accountsApi = {
  config: async (): Promise<AuthConfig> => (await api.get('/api/auth/config')).data,
  listUsers: async (): Promise<UserAccount[]> => {
    const response = await api.get('/api/users')
    return response.data.users
  },

  createUser: async (data: { username: string; password: string; role: Role }): Promise<UserAccount> => {
    const response = await api.post('/api/users', data)
    return response.data.user
  },

  updateUser: async (id: number, data: { password?: string; role?: Role }): Promise<UserAccount> => {
    const response = await api.put(`/api/users/${id}`, data)
    return response.data.user
  },

  revokeSSOSessions: async (id: number): Promise<void> => {
    await api.post(`/api/users/${id}/revoke-sessions`)
  },

  deleteUser: async (id: number): Promise<void> => {
    await api.delete(`/api/users/${id}`)
  },
}

export const getFrontendSystemInfo = async (): Promise<FrontendSystemInfo> => {
  const response = await fetch('/system-info')
  if (!response.ok) {
    throw new Error(`system-info request failed: ${response.status}`)
  }
  return response.json()
}

export default api
