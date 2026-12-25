// 2026-11-14: REV01 - Preserve existing production retention preferences during v1.1 download integration; no behavioral changes.
'use client'

import { PageTitle } from '@/app/navigation'

import { useCallback, useEffect, useState } from 'react'
import { certificateApi, CASettings } from '@/lib/api'
import KeyTypeOptions from '@/components/KeyTypeOptions'
import { Copy } from 'lucide-react'
import { toast } from 'react-hot-toast'
import { useAuth } from '@/contexts/AuthContext'
import UserManagement from './user-management'
import ChangePassword from './change-password'
import SSOSettingsCard from './sso-settings'
import SystemInfo from './system-info'
import UITLSSettings from './ui-tls'
import { saveTheme } from '@/lib/theme'
import { copyToClipboard } from '@/lib/copy-to-clipboard'

export default function Settings() {
  const { admin } = useAuth()
  const canEdit = admin?.role === 'admin'
  const [settings, setSettings] = useState<CASettings | null>(null)
  const [loading, setLoading] = useState(true)
  const [defaultKeyType, setDefaultKeyType] = useState<CASettings['default_key_type']>('ec-p384')
  const [defaultDays, setDefaultDays] = useState('')
  const [defaultDNSSuffix, setDefaultDNSSuffix] = useState('')
  const [appendDNSSuffix, setAppendDNSSuffix] = useState(false)
  const [retainCertificates, setRetainCertificates] = useState(false)
  const [savingIssuanceDefaults, setSavingIssuanceDefaults] = useState(false)

  const applySettings = useCallback((response: CASettings) => {
    setSettings(response)
    setDefaultKeyType(response.default_key_type)
    setDefaultDays(response.default_validity_days ? String(response.default_validity_days) : '')
    setDefaultDNSSuffix(response.default_dns_suffix)
    setAppendDNSSuffix(response.append_dns_suffix)
    setRetainCertificates(response.retain_certificates)
  }, [])

  useEffect(() => {
    let polling = false
    const controller = new AbortController()
    const timer = window.setInterval(async () => {
      if (document.hidden || polling) return
      polling = true
      try {
        const response = await fetch('/health', { cache: 'no-store', credentials: 'omit', signal: controller.signal })
        if (!response.ok) throw new Error('Health unavailable')
        if (!controller.signal.aborted) {
          const health = await response.json()
          setSettings(previous => {
            if (!previous) return previous
            const managed = previous.ui_tls && !previous.ui_tls.files && health.renewal
            const ui_tls = managed ? { ...previous.ui_tls, ...health.renewal } : health.ui_tls ?? previous.ui_tls
            return { ...previous, ca_available: health.ca_available, ui_tls }
          })
        }
      } catch {
        if (!controller.signal.aborted) setSettings(previous => previous && ({ ...previous, ca_available: false }))
      } finally {
        polling = false
      }
    }, 10000)
    certificateApi.getCASettings().then(applySettings).catch(error => {
      console.error('Failed to load CA settings:', error)
      toast.error('Failed to load CA settings')
    }).finally(() => setLoading(false))
    return () => { controller.abort(); window.clearInterval(timer) }
  }, [applySettings])

  const saveIssuanceDefaults = async () => {
    setSavingIssuanceDefaults(true)
    try {
      const response = await certificateApi.updateCASettings({
        default_key_type: defaultKeyType,
        default_validity_days: Number(defaultDays),
        default_dns_suffix: defaultDNSSuffix,
        append_dns_suffix: appendDNSSuffix,
        retain_certificates: retainCertificates,
      })

      applySettings(response)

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
      <div className="loading-area">
        <p role="status">Loading…</p>
      </div>
    )
  }

  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-4xl">
        <header className="page-heading">
          <PageTitle>CA settings</PageTitle>
        </header>
        <nav className="section-links" aria-label="Settings sections">
          <a href="#authority">Authority</a>
          <a href="#issuance">Issuance defaults</a>
          {settings?.ui_tls && <a href="#ui-tls">HTTPS certificate</a>}
          {admin?.auth_source === 'local' && <a href="#account">My account</a>}
          {canEdit && <><a href="#users">Users</a><a href="#sso">Single sign-on</a></>}
          <a href="#appearance">Appearance</a>
          <a href="#system">System</a>
        </nav>

        <div className="space-y-3">
          {/* CA Information */}
          <div id="authority" className="panel">
            <div className="px-4 py-2.5 border-b border-line">
              <h2 className="text-base font-semibold text-ink">Certificate Authority Information</h2>
            </div>
            <div className="p-4 space-y-3">
              <div>
                <label className="block text-sm font-medium text-body">CA URL</label>
                <div className="mt-1 flex items-center">
                  <input
                    type="text"
                    aria-label="CA URL" value={settings?.ca_url || ''}
                    readOnly
                    className="flex-1 block w-full border-control rounded-md shadow-sm bg-canvas sm:text-sm"
                  />
                  <button
                    aria-label="Copy CA URL" onClick={() => copyToClipboard(settings?.ca_url || '')}
                    className="ml-2 inline-flex items-center px-3 py-2 border border-control shadow-sm text-sm leading-4 font-medium rounded-md text-body bg-surface hover:bg-canvas"
                  >
                    <Copy className="h-4 w-4" />
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-sm font-medium text-body">Root Fingerprint</label>
                <div className="mt-1 flex items-center">
                  <input
                    type="text"
                    aria-label="Root fingerprint" value={settings?.root_fingerprint || 'Not available'}
                    readOnly
                    className="flex-1 block w-full border-control rounded-md shadow-sm bg-canvas sm:text-sm font-mono"
                  />
                  <button
                    aria-label="Copy root fingerprint" onClick={() => copyToClipboard(settings?.root_fingerprint || '')}
                    className="ml-2 inline-flex items-center px-3 py-2 border border-control shadow-sm text-sm leading-4 font-medium rounded-md text-body bg-surface hover:bg-canvas"
                  >
                    <Copy className="h-4 w-4" />
                  </button>
                </div>
              </div>

              <p role="status" className="text-sm text-body">
                {settings?.ca_available ? 'Step CA is reachable.' : 'Step CA is unavailable or still being checked. Issuance and managed renewal may be delayed.'}
              </p>
            </div>
          </div>

          {/* Certificate Issuance Defaults */}
          <div id="issuance" className="panel">
            <div className="px-4 py-2.5 border-b border-line">
              <h2 className="text-base font-semibold text-ink">Certificate Issuance Defaults</h2>
              <p className="mt-1 text-sm text-subtle">
                Optional conveniences for issuing certificates. These settings do not change the CA itself.
              </p>
            </div>
            <form className="p-4 space-y-3" onSubmit={event => {
              event.preventDefault()
              if (canEdit && settings && !savingIssuanceDefaults) void saveIssuanceDefaults()
            }}>
              <div>
                <label htmlFor="default_key_type" className="block text-sm font-medium text-body">Default Key Type</label>
                <select id="default_key_type" disabled={!canEdit} value={defaultKeyType}
                  onChange={event => setDefaultKeyType(event.target.value as CASettings['default_key_type'])}
                  className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm">
                  <KeyTypeOptions />
                </select>
              </div>

              <div>
                <label htmlFor="default_validity_days" className="block text-sm font-medium text-body">Default Validity (Days)</label>
                <input id="default_validity_days" type="number" min={1} max={settings?.max_validity_days ?? 106751}
                  disabled={!canEdit || settings?.max_validity_days === 0} value={defaultDays} placeholder="CA default"
                  aria-describedby="validity-help" onChange={event => setDefaultDays(event.target.value)}
                  className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm" />
                <p id="validity-help" className="mt-1 text-sm text-subtle">
                  Leave blank to use the CA default.{settings?.max_validity_days !== undefined && ` CA maximum: ${settings.max_validity_days} whole days.`}
                </p>
              </div>

              <div>
                <label htmlFor="default_dns_suffix" className="block text-sm font-medium text-body">
                  Default DNS Suffix
                </label>
                <input
                  id="default_dns_suffix" disabled={!canEdit}
                  type="text"
                  value={defaultDNSSuffix}
                  onChange={(event) => setDefaultDNSSuffix(event.target.value)}
                  className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
                  placeholder="example.com"
                />
                <p className="mt-1 text-sm text-subtle">
                  Example: entering <span className="font-mono">server01</span> when the suffix is <span className="font-mono">example.com</span> will issue for <span className="font-mono">server01.example.com</span>.
                </p>
              </div>

              <div className="flex items-start">
                <input
                  id="append_dns_suffix" disabled={!canEdit}
                  type="checkbox"
                  checked={appendDNSSuffix}
                  onChange={(event) => setAppendDNSSuffix(event.target.checked)}
                  className="mt-1 h-4 w-4 text-brand border-control rounded focus:ring-brand"
                />
                <div className="ml-3">
                  <label htmlFor="append_dns_suffix" className="text-sm font-medium text-body">
                    Append default DNS suffix when issuing certificates
                  </label>
                  <p className="text-sm text-subtle">
                    When disabled, the Common Name field remains unchanged and accepts a complete hostname as usual.
                  </p>
                </div>
              </div>

              {/* Certificate retention settings */}
              <div className="border-t border-line pt-5 space-y-4">
                <div className="flex items-start">
                  <input
                    id="retain_certificates" disabled={!canEdit}
                    type="checkbox"
                    checked={retainCertificates}
                    onChange={(event) => setRetainCertificates(event.target.checked)}
                    className="mt-1 h-4 w-4 text-brand border-control rounded focus:ring-brand"
                  />
                  <div className="ml-3">
                    <label
                      htmlFor="retain_certificates"
                      className="text-sm font-medium text-body"
                    >
                      Retain issued certificates for future download
                    </label>
                    <p className="text-sm text-subtle">
                      Store newly issued certificates and CA chains so they
                      can be downloaded again later. Save the private key from the first bundle.
                    </p>
                  </div>
                </div>

                <p className="text-xs text-subtle">
                  These preferences apply only to newly issued certificates.
                  Disabling retention does not delete previously retained files.
                </p>
              </div>

              <div>
                {canEdit && (<button
                  type="submit"
                  disabled={!settings || savingIssuanceDefaults}
                  className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-action hover:bg-action-hover disabled:opacity-50"
                >
                  {savingIssuanceDefaults ? 'Saving...' : 'Save Issuance Defaults'}
                </button>)}
              </div>
            </form>
          </div>

          {settings?.ui_tls && <UITLSSettings available={settings.ca_available} initial={settings.ui_tls} canEdit={canEdit} />}
          {admin?.auth_source === 'local' && <div id="account"><ChangePassword /></div>}
          {canEdit && <><div id="users"><UserManagement /></div><div id="sso"><SSOSettingsCard /></div></>}
          <section id="appearance" className="panel p-4">
            <h2 className="text-lg font-medium">Appearance</h2>
            <p className="mt-1 text-sm text-subtle">Use the theme button beside your account in the navigation to choose light or dark for this browser.</p>
            <button type="button" className="mt-3 rounded-md border border-control px-3 py-2 text-sm font-medium hover:bg-soft"
              onClick={() => { saveTheme(null); toast.success('Theme now follows your device') }}>
              Use device theme
            </button>
          </section>
          <div id="system"><SystemInfo /></div>
        </div>
      </div>
    </div>
  )
}
