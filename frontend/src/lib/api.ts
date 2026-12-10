import axios from 'axios'

let apiUrl: Promise<string> | undefined

function getApiUrl(): Promise<string> {
  if (!apiUrl) {
    apiUrl = fetch('/config', { cache: 'no-store' })
      .then(async response => {
        if (!response.ok) throw new Error(`Failed to fetch config: ${response.status}`)
        const config = await response.json()
        return config.apiUrl || '/'
      })
      .catch(error => {
        apiUrl = undefined
        throw error
      })
  }
  return apiUrl
}

const api = axios.create({
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use(async config => {
  config.baseURL ??= await getApiUrl()
  return config
})

export interface Certificate {
  serial: string
  id: string
  cn: string
  sans: string[]
  not_after: string
  status: string
  key_strategy: string
  created_at: string
  updated_at: string
}

export interface IssueRequest {
  cn: string
  sans: string[]
  not_after_days: number
  format: 'pem' | 'pfx'
  pfx_password?: string
}

export interface SignCSRRequest {
  csr_pem: string
  not_after_days: number
}

export interface CertBundle {
  data: string
  filename: string
  mime_type: string
}

export interface CASettings {
  ca_url: string
  root_fingerprint: string
  acme_directories: string[]
}

export const certificateApi = {
  // Issue a new certificate
  issueCertificate: async (data: IssueRequest) => {
    const response = await api.post('/api/certs/issue', data)
    return response.data
  },

  // Sign a CSR
  signCSR: async (data: SignCSRRequest) => {
    const response = await api.post('/api/certs/sign-csr', data)
    return response.data
  },

  // List certificates
  listCertificates: async (params?: {
    limit?: number
    offset?: number
    status?: string
  }) => {
    const response = await api.get('/api/certs', { params })
    return response.data
  },

  // Get a specific certificate
  getCertificate: async (id: string) => {
    const response = await api.get(`/api/certs/${id}`)
    return response.data
  },

  // Renew a certificate
  renewCertificate: async (id: string) => {
    const response = await api.post(`/api/certs/${id}/renew`)
    return response.data
  },

  // Revoke a certificate
  revokeCertificate: async (id: string) => {
    const response = await api.post(`/api/certs/${id}/revoke`)
    return response.data
  },

  // Get CA settings
  getCASettings: async () => {
    const response = await api.get('/api/settings/ca')
    return response.data
  },

  // Health check
  health: async () => {
    const response = await api.get('/health')
    return response.data
  },
}

export default api
