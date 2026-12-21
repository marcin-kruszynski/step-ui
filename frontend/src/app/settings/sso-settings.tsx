'use client'

// Single sign-on (OIDC) settings card for the Settings page. Admin-only --
// the backend independently 403s these calls for a viewer.

import { useEffect, useMemo, useState } from 'react'
import { copyToClipboard } from '@/lib/copy-to-clipboard'
import { toast } from 'react-hot-toast'
import { Copy, KeyRound, CheckCircle, XCircle, ChevronDown, ChevronRight, PlugZap } from 'lucide-react'
import { publicApiEndpoint, ssoSettingsApi, SSOSettings, SSOTestResult } from '@/lib/api'
import { useRegisterNavigationGuard } from '@/lib/navigation-guard'

const UNSAVED_WARNING = 'You have unsaved single sign-on settings. Leave without saving?'

const inputClass =
  'mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm'

// Everything except the secret-state marker, for change detection.
function comparable(s: SSOSettings, newSecret: string) {
  const { client_secret, active, ...rest } = s
  void client_secret
  void active
  return JSON.stringify({ ...rest, newSecret })
}

function Field({
  id,
  label,
  required,
  help,
  children,
}: {
  id: string
  label: string
  required?: boolean
  help?: React.ReactNode
  children: React.ReactNode
}) {
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium text-body">
        {label}
        {required && <span className="text-danger"> *</span>}
      </label>
      {children}
      {help && <p className="mt-1 text-xs text-subtle">{help}</p>}
    </div>
  )
}

export default function SSOSettingsCard() {
  const [oidcCallbackUrl, setCallbackUrl] = useState('')
  useEffect(() => { publicApiEndpoint('/api/auth/oidc/callback').then(setCallbackUrl).catch(() => {}) }, [])
  const [saved, setSaved] = useState<SSOSettings | null>(null)
  const [draft, setDraft] = useState<SSOSettings | null>(null)
  const [newSecret, setNewSecret] = useState('')
  const [replacingSecret, setReplacingSecret] = useState(false)
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string; detail?: SSOTestResult } | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)

  useEffect(() => {
    ssoSettingsApi
      .get()
      .then((s) => {
        setSaved(s)
        setDraft(s)
        if (s.trust_ca_root || s.extra_ca_pem || s.groups_claim !== 'groups' || s.username_claim !== 'preferred_username' || s.scopes !== 'openid profile email') {
          setShowAdvanced(true)
        }
      })
      .catch((err) => setLoadError(err.response?.data?.error || 'Failed to load single sign-on settings'))
  }, [])

  const dirty = useMemo(
    () => !!saved && !!draft && comparable(saved, '') !== comparable(draft, newSecret.trim()),
    [saved, draft, newSecret]
  )
  useRegisterNavigationGuard(dirty ? UNSAVED_WARNING : null)

  if (loadError) {
    return (
      <div className="panel p-4">
        <h2 className="text-base font-semibold text-ink">Single Sign-On</h2>
        <p className="mt-2 text-sm text-danger">{loadError}</p>
      </div>
    )
  }
  if (!draft || !saved) {
    return null
  }

  const set = <K extends keyof SSOSettings>(key: K, value: SSOSettings[K]) =>
    setDraft((d) => (d ? { ...d, [key]: value } : d))

  const secretState = saved.client_secret // 'set' | 'unset' | 'undecryptable'
  const editingSecret = secretState !== 'set' || replacingSecret
  const validInterval = Number.isInteger(draft.check_seconds) && draft.check_seconds >= 30 && draft.check_seconds <= 300

  const save = async () => {
    setSaving(true)
    try {
      const result = await ssoSettingsApi.save({ ...draft, client_secret: newSecret.trim() })
      setSaved(result)
      setDraft(result)
      setNewSecret('')
      setReplacingSecret(false)
      setTestResult(null)
      toast.success(
        result.enabled ? 'Single sign-on settings saved. Changed access settings require a new sign-in.' : 'Single sign-on settings saved. SSO is off.'
      )
    } catch (err: any) {
      toast.error(err.response?.data?.error || 'Failed to save single sign-on settings', { duration: 8000 })
    } finally {
      setSaving(false)
    }
  }

  const discard = () => {
    setDraft(saved)
    setNewSecret('')
    setReplacingSecret(false)
  }

  const test = async () => {
    setTesting(true)
    setTestResult(null)
    try {
      const r = await ssoSettingsApi.test()
      const warnings = r.warnings && r.warnings.length ? ` Note: ${r.warnings.join('; ')}.` : ''
      setTestResult({ ok: true, text: r.message + warnings, detail: r })
    } catch (err: any) {
      setTestResult({ ok: false, text: err.response?.data?.error || 'Test failed' })
    } finally {
      setTesting(false)
    }
  }


  const status = saved.active ? (
    <span className="inline-flex items-center rounded px-2 py-0.5 text-xs font-medium bg-success-soft text-success">On</span>
  ) : saved.enabled ? (
    <span className="inline-flex items-center rounded px-2 py-0.5 text-xs font-medium bg-warning-soft text-warning">
      On, but not running (see backend log)
    </span>
  ) : (
    <span className="inline-flex items-center rounded px-2 py-0.5 text-xs font-medium bg-soft text-body">Off</span>
  )

  return (
    <div className="panel">
      <div className="px-4 py-2.5 border-b border-line flex items-start justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-ink flex items-center gap-2">
            <KeyRound className="h-5 w-5 text-subtle" />
            Single Sign-On (OIDC) {status}
          </h2>
          <p className="mt-1 text-sm text-subtle">
            Let people sign in through Authentik or another OpenID Connect provider. Local accounts keep working
            regardless, so you can always get in if the provider is down.
          </p>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={draft.enabled}
          aria-label="Single sign-on on or off"
          onClick={() => set('enabled', !draft.enabled)}
          className={`relative mt-1 inline-flex h-6 w-11 shrink-0 rounded-full border-2 border-transparent transition-colors ${
            draft.enabled ? 'bg-success-fill' : 'bg-control'
          }`}
        >
          <span
            className={`inline-block h-5 w-5 transform rounded-full bg-white shadow transition ${
              draft.enabled ? 'translate-x-5' : 'translate-x-0'
            }`}
          />
        </button>
      </div>

      <div className="p-4 space-y-3">
        {/* Redirect URI to register at the provider */}
        <div className="rounded-md bg-tint px-4 py-3">
          <p className="text-sm text-brand">
            Register this as the <strong>redirect URI</strong> at your provider (Authentik: Strict, Authorization):
          </p>
          <div className="mt-2 flex items-center gap-2">
            <code className="flex-1 text-sm bg-surface rounded border border-line px-2 py-1 break-all">{oidcCallbackUrl}</code>
            <button
              onClick={() => copyToClipboard(oidcCallbackUrl)}
              className="inline-flex items-center px-2 py-1 border border-line rounded-md text-sm text-brand bg-surface hover:bg-tint"
              title="Copy"
            >
              <Copy className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <Field
            id="sso-issuer"
            label="Issuer URL"
            required
            help="Exactly as the provider shows it. Authentik: https://<host>/application/o/<slug>/ (with the trailing slash)."
          >
            <input
              id="sso-issuer"
              className={inputClass}
              value={draft.issuer_url}
              onChange={(e) => set('issuer_url', e.target.value)}
              placeholder="https://sso.example.com/application/o/step-ui/"
            />
          </Field>
          <Field id="sso-name" label="Button label" help={`Shown as "Sign in with ${draft.provider_name || 'SSO'}".`}>
            <input
              id="sso-name"
              className={inputClass}
              value={draft.provider_name}
              onChange={(e) => set('provider_name', e.target.value)}
              placeholder="Authentik"
            />
          </Field>
          <Field id="sso-client" label="Client ID" required>
            <input id="sso-client" className={inputClass} value={draft.client_id} onChange={(e) => set('client_id', e.target.value)} />
          </Field>
          <Field id="sso-secret" label="Client secret" required help="Stored encrypted and never shown again.">
            {!editingSecret ? (
              <div className="mt-1 flex items-center gap-3">
                <span className="flex-1 px-3 py-2 rounded-md bg-canvas border border-line text-sm text-subtle">•••••••• saved</span>
                <button type="button" className="text-sm text-brand hover:text-brand" onClick={() => setReplacingSecret(true)}>
                  Replace
                </button>
              </div>
            ) : (
              <div className="mt-1 flex items-center gap-3">
                <input
                  id="sso-secret"
                  type="password"
                  autoComplete="new-password"
                  className="block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
                  value={newSecret}
                  onChange={(e) => setNewSecret(e.target.value)}
                />
                {secretState === 'set' && (
                  <button
                    type="button"
                    className="text-sm text-body hover:text-ink"
                    onClick={() => {
                      setReplacingSecret(false)
                      setNewSecret('')
                    }}
                  >
                    Cancel
                  </button>
                )}
              </div>
            )}
            {secretState === 'undecryptable' && !newSecret && (
              <p className="mt-1 text-xs text-danger">Saved, but can&apos;t be decrypted with the current settings key. Re-enter it.</p>
            )}
          </Field>
          <div className="sm:col-span-2">
            <Field id="sso-redirect" label="Redirect URI" required help="Must match the provider's redirect URI exactly.">
              <div className="flex items-center gap-3">
                <input
                  id="sso-redirect"
                  className={inputClass}
                  value={draft.redirect_url}
                  onChange={(e) => set('redirect_url', e.target.value)}
                  placeholder={oidcCallbackUrl}
                />
                {draft.redirect_url !== oidcCallbackUrl && (
                  <button
                    type="button"
                    onClick={() => set('redirect_url', oidcCallbackUrl)}
                    className="mt-1 shrink-0 text-sm text-brand hover:text-brand"
                  >
                    Use the address above
                  </button>
                )}
              </div>
            </Field>
          </div>
          <Field id="sso-admin" label="Admin group" help="Members get full access. Case-sensitive.">
            <input
              id="sso-admin"
              className={inputClass}
              value={draft.admin_group}
              onChange={(e) => set('admin_group', e.target.value)}
              placeholder="stepui-admins"
            />
          </Field>
          <Field id="sso-viewer" label="Viewer group" help="Members get read-only access. Anyone in neither group is refused.">
            <input
              id="sso-viewer"
              className={inputClass}
              value={draft.viewer_group}
              onChange={(e) => set('viewer_group', e.target.value)}
              placeholder="stepui-viewers"
            />
          </Field>
        </div>

        <Field
          id="sso-check"
          label="Check active sessions every (seconds)"
          help="30–300 seconds, default 300. Idle sessions are checked on their next request. Changing the interval requires a new SSO sign-in."
        >
          <input id="sso-check" type="number" min={30} max={300} step={1} required
            className={inputClass} value={draft.check_seconds || ''} aria-invalid={!validInterval}
            onChange={event => set('check_seconds', Number(event.target.value))} />
        </Field>
        <p className="text-sm text-subtle">
          Enable the refresh token grant for this client and include current groups in UserInfo.
          If your provider requires an extra scope or consent, configure it under Advanced and at the provider.
          Test a sign-in after setup. Discovery alone cannot confirm refresh or group access.
        </p>

        {/* Advanced */}
        <div>
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="inline-flex items-center text-sm font-medium text-body hover:text-ink"
          >
            {showAdvanced ? <ChevronDown className="h-4 w-4 mr-1" /> : <ChevronRight className="h-4 w-4 mr-1" />}
            Advanced
          </button>
          {showAdvanced && (
            <div className="mt-4 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <Field id="sso-groupsclaim" label="Groups claim">
                  <input
                    id="sso-groupsclaim"
                    className={inputClass}
                    value={draft.groups_claim}
                    onChange={(e) => set('groups_claim', e.target.value)}
                  />
                </Field>
                <Field id="sso-userclaim" label="Username claim">
                  <input
                    id="sso-userclaim"
                    className={inputClass}
                    value={draft.username_claim}
                    onChange={(e) => set('username_claim', e.target.value)}
                  />
                </Field>
                <Field id="sso-scopes" label="Scopes">
                  <input id="sso-scopes" className={inputClass} value={draft.scopes} onChange={(e) => set('scopes', e.target.value)} />
                </Field>
              </div>
              <label className="flex items-start gap-3">
                <input
                  type="checkbox"
                  className="mt-1 rounded border-control text-brand focus:ring-brand"
                  checked={draft.trust_ca_root}
                  onChange={(e) => set('trust_ca_root', e.target.checked)}
                />
                <span>
                  <span className="block text-sm font-medium text-body">Trust this CA&apos;s root for the provider</span>
                  <span className="block text-xs text-subtle">
                    Only needed if the provider&apos;s certificate was issued by your step-ca. Publicly trusted certificates work
                    without it.
                  </span>
                </span>
              </label>
              <Field
                id="sso-pem"
                label="Extra CA certificates (optional)"
                help="PEM certificates to trust for the provider, for a certificate from some other private CA."
              >
                <textarea
                  id="sso-pem"
                  rows={4}
                  className={`${inputClass} font-mono text-xs`}
                  value={draft.extra_ca_pem}
                  onChange={(e) => set('extra_ca_pem', e.target.value)}
                  placeholder="-----BEGIN CERTIFICATE-----"
                />
              </Field>
            </div>
          )}
        </div>

        {testResult && (
          <div
            className={`rounded-md px-4 py-3 text-sm flex items-start gap-2 ${
              testResult.ok ? 'bg-success-soft text-success' : 'bg-danger-soft text-danger'
            }`}
          >
            {testResult.ok ? <CheckCircle className="h-4 w-4 mt-0.5 shrink-0" /> : <XCircle className="h-4 w-4 mt-0.5 shrink-0" />}
            <span className="break-words">{testResult.text}</span>
          </div>
        )}
      </div>

      <div className="px-4 py-2.5 border-t border-line flex flex-wrap items-center justify-between gap-3">
        <button
          onClick={test}
          disabled={testing || dirty || !saved.issuer_url}
          title={dirty ? 'Save your changes first' : 'Check the saved settings against the provider (no sign-in)'}
          className="inline-flex items-center px-3 py-2 border border-control shadow-sm text-sm font-medium rounded-md text-body bg-surface hover:bg-canvas disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <PlugZap className={`h-4 w-4 mr-2 ${testing ? 'animate-pulse' : ''}`} />
          Test connection
        </button>
        <div className="flex items-center gap-3">
          {dirty && <span className="text-sm text-subtle">Unsaved changes</span>}
          <button
            onClick={discard}
            disabled={!dirty || saving}
            className="px-4 py-2 border border-control rounded-md text-sm font-medium text-body bg-surface hover:bg-canvas disabled:opacity-50 disabled:cursor-not-allowed"
          >
            Discard
          </button>
          <button
            onClick={save}
            disabled={!dirty || saving || !validInterval}
            className="px-4 py-2 rounded-md text-sm font-medium text-white bg-action hover:bg-action-hover disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {saving ? 'Saving…' : 'Save'}
          </button>
        </div>
      </div>
    </div>
  )
}
