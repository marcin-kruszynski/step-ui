// 2026-11-14: REV01 - Preserve existing production retention preferences during v1.1 download integration; no behavioral changes.
'use client'

import { useEffect, useState } from 'react'
import { certificateApi, CASettings } from '@/lib/api'
import { Copy } from 'lucide-react'
import { toast } from 'react-hot-toast'
import Link from 'next/link'
import { useAuth } from '@/contexts/AuthContext'
import UserManagement from './user-management'
import ChangePassword from './change-password'
import SSOSettingsCard from './sso-settings'
import SystemInfo from './system-info'
import { copyToClipboard } from '@/lib/copy-to-clipboard'

export default function Settings() {
  const { admin } = useAuth()
  const canEdit = admin?.role === 'admin'
  const [settings, setSettings] = useState<CASettings | null>(null)
  const [loading, setLoading] = useState(true)
  const [defaultDNSSuffix, setDefaultDNSSuffix] = useState('')
  const [appendDNSSuffix, setAppendDNSSuffix] = useState(false)
  const [retainCertificates, setRetainCertificates] = useState(false)
  const [savingIssuanceDefaults, setSavingIssuanceDefaults] = useState(false)

  const loadSettings = async () => {
    try {
      const response = await certificateApi.getCASettings()
      setSettings(response)
      setDefaultDNSSuffix(response.default_dns_suffix || '')
      setAppendDNSSuffix(response.append_dns_suffix || false)
      setRetainCertificates(response.retain_certificates || false)
    } catch (error) {
      console.error('Failed to load CA settings:', error)
      toast.error('Failed to load CA settings')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadSettings()
  }, [])

  const saveIssuanceDefaults = async () => {
    setSavingIssuanceDefaults(true)
    try {
      const response = await certificateApi.updateCASettings({
        default_dns_suffix: defaultDNSSuffix,
        append_dns_suffix: appendDNSSuffix,
        retain_certificates: retainCertificates,
      })

      setDefaultDNSSuffix(response.default_dns_suffix)
      setAppendDNSSuffix(response.append_dns_suffix)
      setRetainCertificates(response.retain_certificates)
      setSettings(current => current ? {
        ...current,
        default_dns_suffix: response.default_dns_suffix,
        append_dns_suffix: response.append_dns_suffix,
        retain_certificates: response.retain_certificates,
      } : current)

      toast.success('Certificate issuance defaults saved!')
    } catch (error: any) {
      console.error('Failed to save certificate issuance defaults:', error)
      toast.error(error.response?.data?.error || 'Failed to save certificate issuance defaults')
    } finally {
      setSavingIssuanceDefaults(false)
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="animate-spin rounded-full h-32 w-32 border-b-2 border-blue-500"></div>
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-gray-50">
      <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <div className="mb-8">
          <div className="flex items-center">
            <Link
              href="/"
              className="text-blue-600 hover:text-blue-500 text-sm font-medium"
            >
              ← Back to Dashboard
            </Link>
          </div>
          <h1 className="mt-4 text-3xl font-bold text-gray-900">CA Settings</h1>
          <p className="mt-2 text-gray-600">Certificate Authority configuration and system information</p>
        </div>

        <div className="space-y-8">
          {/* CA Information */}
          <div className="bg-white rounded-lg shadow">
            <div className="px-6 py-4 border-b border-gray-200">
              <h2 className="text-lg font-medium text-gray-900">Certificate Authority Information</h2>
            </div>
            <div className="p-6 space-y-4">
              <div>
                <label className="block text-sm font-medium text-gray-700">CA URL</label>
                <div className="mt-1 flex items-center">
                  <input
                    type="text"
                    value={settings?.ca_url || ''}
                    readOnly
                    className="flex-1 block w-full border-gray-300 rounded-md shadow-sm bg-gray-50 sm:text-sm"
                  />
                  <button
                    onClick={() => copyToClipboard(settings?.ca_url || '')}
                    className="ml-2 inline-flex items-center px-3 py-2 border border-gray-300 shadow-sm text-sm leading-4 font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50"
                  >
                    <Copy className="h-4 w-4" />
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700">Root Fingerprint</label>
                <div className="mt-1 flex items-center">
                  <input
                    type="text"
                    value={settings?.root_fingerprint || 'Not available'}
                    readOnly
                    className="flex-1 block w-full border-gray-300 rounded-md shadow-sm bg-gray-50 sm:text-sm font-mono"
                  />
                  <button
                    onClick={() => copyToClipboard(settings?.root_fingerprint || '')}
                    className="ml-2 inline-flex items-center px-3 py-2 border border-gray-300 shadow-sm text-sm leading-4 font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50"
                  >
                    <Copy className="h-4 w-4" />
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700">ACME Directories</label>
                <div className="mt-1">
                  {settings?.acme_directories?.map((dir, index) => (
                    <div key={index} className="flex items-center mb-2">
                      <input
                        type="text"
                        value={dir}
                        readOnly
                        className="flex-1 block w-full border-gray-300 rounded-md shadow-sm bg-gray-50 sm:text-sm"
                      />
                      <button
                        onClick={() => copyToClipboard(dir)}
                        className="ml-2 inline-flex items-center px-3 py-2 border border-gray-300 shadow-sm text-sm leading-4 font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50"
                      >
                        <Copy className="h-4 w-4" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {admin?.auth_source === 'local' && <ChangePassword />}
          {canEdit && <><UserManagement /><SSOSettingsCard /></>}
          {/* Certificate Issuance Defaults */}
          <div className="bg-white rounded-lg shadow">
            <div className="px-6 py-4 border-b border-gray-200">
              <h2 className="text-lg font-medium text-gray-900">Certificate Issuance Defaults</h2>
              <p className="mt-1 text-sm text-gray-500">
                Optional conveniences for issuing certificates. These settings do not change the CA itself.
              </p>
            </div>
            <div className="p-6 space-y-4">
              <div>
                <label htmlFor="default_dns_suffix" className="block text-sm font-medium text-gray-700">
                  Default DNS Suffix
                </label>
                <input
                  id="default_dns_suffix" disabled={!canEdit}
                  type="text"
                  value={defaultDNSSuffix}
                  onChange={(event) => setDefaultDNSSuffix(event.target.value)}
                  className="mt-1 block w-full border-gray-300 rounded-md shadow-sm focus:ring-blue-500 focus:border-blue-500 sm:text-sm"
                  placeholder="example.com"
                />
                <p className="mt-1 text-sm text-gray-500">
                  Example: entering <span className="font-mono">server01</span> when the suffix is <span className="font-mono">example.com</span> will issue for <span className="font-mono">server01.example.com</span>.
                </p>
              </div>

              <div className="flex items-start">
                <input
                  id="append_dns_suffix" disabled={!canEdit}
                  type="checkbox"
                  checked={appendDNSSuffix}
                  onChange={(event) => setAppendDNSSuffix(event.target.checked)}
                  className="mt-1 h-4 w-4 text-blue-600 border-gray-300 rounded focus:ring-blue-500"
                />
                <div className="ml-3">
                  <label htmlFor="append_dns_suffix" className="text-sm font-medium text-gray-700">
                    Append default DNS suffix when issuing certificates
                  </label>
                  <p className="text-sm text-gray-500">
                    When disabled, the Common Name field remains unchanged and accepts a complete hostname as usual.
                  </p>
                </div>
              </div>

              {/* Certificate retention settings */}
              <div className="border-t border-gray-200 pt-5 space-y-4">
                <div className="flex items-start">
                  <input
                    id="retain_certificates" disabled={!canEdit}
                    type="checkbox"
                    checked={retainCertificates}
                    onChange={(event) => setRetainCertificates(event.target.checked)}
                    className="mt-1 h-4 w-4 text-blue-600 border-gray-300 rounded focus:ring-blue-500"
                  />
                  <div className="ml-3">
                    <label
                      htmlFor="retain_certificates"
                      className="text-sm font-medium text-gray-700"
                    >
                      Retain issued certificates for future download
                    </label>
                    <p className="text-sm text-gray-500">
                      Store newly issued certificates and CA chains so they
                      can be downloaded again later. Save the private key from the first bundle.
                    </p>
                  </div>
                </div>

                <p className="text-xs text-gray-500">
                  These preferences apply only to newly issued certificates.
                  Disabling retention does not delete previously retained files.
                </p>
              </div>

              <div>
                {canEdit && (<button
                  type="button"
                  onClick={saveIssuanceDefaults}
                  disabled={savingIssuanceDefaults}
                  className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50"
                >
                  {savingIssuanceDefaults ? 'Saving...' : 'Save Issuance Defaults'}
                </button>)}
              </div>
            </div>
          </div>

          <SystemInfo />
        </div>
      </div>
    </div>
  )
}
