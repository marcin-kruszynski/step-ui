'use client'

import { PageTitle } from '@/app/navigation'

// Certificate alerts: settings, destinations, status and history. Self-contained
// (with lib/alerts-api.ts) so the feature can be removed cleanly. Only
// the administrator view loads the schema and settings.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { toast } from 'react-hot-toast'
import { Bell, BellOff, Plus, Trash2, Send, RefreshCw, CheckCircle, XCircle, AlertTriangle, Clock } from 'lucide-react'
import { useAuth } from '@/contexts/AuthContext'
import { useRegisterNavigationGuard } from '@/lib/navigation-guard'
import { formatDate } from '@/lib/utils'
import {
  alertsApi,
  AlertConfig,
  AlertField,
  AlertStatus,
  AlertSummary,
  AlertTypeSchema,
  SecretState,
} from '@/lib/alerts-api'

const UNSAVED_WARNING = 'You have unsaved alert settings. Leave without saving?'

interface DraftDestination {
  localKey: string
  id: string // '' until saved
  name: string
  type: string
  enabled: boolean
  settings: Record<string, string>
  secretStates: Record<string, SecretState>
  newSecrets: Record<string, string>
  clearSecrets: string[]
  replacing: Record<string, boolean>
}

interface Draft {
  enabled: boolean
  thresholdsText: string
  step_ui_url: string
  trust_ca_root: boolean
  time_zone: string
  destinations: DraftDestination[]
}

let localKeyCounter = 0
const nextLocalKey = () => `d${++localKeyCounter}`

function toDraft(cfg: AlertConfig): Draft {
  return {
    enabled: cfg.enabled,
    thresholdsText: (cfg.thresholds || []).join(', '),
    step_ui_url: cfg.step_ui_url || '',
    trust_ca_root: cfg.trust_ca_root,
    time_zone: cfg.time_zone || '',
    destinations: (cfg.destinations || []).map((d) => ({
      localKey: d.id,
      id: d.id,
      name: d.name,
      type: d.type,
      enabled: d.enabled,
      settings: { ...d.settings },
      secretStates: { ...d.secrets },
      newSecrets: {},
      clearSecrets: [],
      replacing: {},
    })),
  }
}

// Everything that would be sent on save -- used to detect unsaved changes
// (UI-only state like "replacing" is left out).
function saveShape(d: Draft) {
  return {
    enabled: d.enabled,
    thresholds: d.thresholdsText,
    url: d.step_ui_url,
    trust: d.trust_ca_root,
    tz: d.time_zone,
    dests: d.destinations.map((x) => ({
      id: x.id, name: x.name, type: x.type, enabled: x.enabled, settings: x.settings,
      newSecrets: Object.fromEntries(Object.entries(x.newSecrets).filter(([, v]) => v !== '')),
      clear: x.clearSecrets,
    })),
  }
}

function parseThresholds(text: string): number[] | null {
  const parts = text.split(/[\s,]+/).filter(Boolean)
  const nums = parts.map((p) => Number(p))
  if (nums.length === 0 || nums.some((n) => !Number.isInteger(n) || n < 1 || n > 365)) return null
  return nums
}

function daysText(daysLeft: number, expired: boolean) {
  if (expired) return daysLeft === 0 ? 'expired today' : `expired ${-daysLeft} day${daysLeft === -1 ? '' : 's'} ago`
  if (daysLeft === 0) return 'expires within a day'
  return `expires in ${daysLeft} day${daysLeft === 1 ? '' : 's'}`
}

function levelLabel(level: number) {
  return level === 0 ? 'Expired' : `${level}-day warning`
}

function relativeTime(iso: string | null) {
  if (!iso) return 'never'
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins} min ago`
  const hrs = Math.round(mins / 60)
  if (hrs < 24) return `${hrs} h ago`
  return formatDate(iso)
}

const inputClass =
  'mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm disabled:bg-canvas disabled:text-subtle'

export default function AlertsPage() {
  const { admin: user } = useAuth()
  if (!user) return null
  return user.role === 'admin' ? <AdminAlerts key={user.id} /> : <ViewerAlerts key={user.id} />
}

function AlertLoading() {
  return <div className="loading-area"><p role="status">Loading…</p></div>
}

function AlertError() {
  return <div role="alert" className="error-panel">Could not load certificate alerts. <button onClick={() => location.reload()}>Retry</button></div>
}

function ViewerAlerts() {
  const [status, setStatus] = useState<AlertSummary | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    alertsApi.status().then(setStatus, () => setFailed(true))
  }, [])

  if (failed) return <AlertError />
  if (!status) return <AlertLoading />

  return (
    <div className="page-shell max-w-4xl">
      <header className="page-heading">
        <PageTitle>Certificate Alerts</PageTitle>
        <p className="record-count">Read-only access.</p>
      </header>
      <div className="panel px-4 py-3">
        <StatusHeading enabled={status.enabled} status={status} />
      </div>
    </div>
  )
}

function StatusHeading({ enabled, status, pending, result }: {
  enabled: boolean
  status: AlertSummary | null
  pending?: boolean
  result?: string
}) {
  return (
    <div className="flex items-start gap-3">
      {(pending ?? enabled) ? (
        <Bell className="h-6 w-6 text-success mt-0.5" />
      ) : (
        <BellOff className="h-6 w-6 text-subtle mt-0.5" />
      )}
      <div>
        <h2 className="text-base font-semibold text-ink">
          Alerts are {enabled ? 'on' : 'off'}
          {pending !== undefined && pending !== enabled && (
            <span className="ml-2 text-sm font-normal text-warning">
              (turning {pending ? 'on' : 'off'} when you save)
            </span>
          )}
        </h2>
        <p className="mt-1 text-sm text-subtle">
          Check interval: {status?.check_interval_minutes ?? 60} minutes. Last check:{' '}
          {relativeTime(status?.last_check ?? null)}
          {result ? ` — ${result}` : ''}
        </p>
      </div>
    </div>
  )
}

function AdminAlerts() {
  const active = useRef(false)
  const [schema, setSchema] = useState<AlertTypeSchema[]>([])
  const [baseline, setBaseline] = useState<Draft | null>(null)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [status, setStatus] = useState<AlertStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [checking, setChecking] = useState(false)
  const [testing, setTesting] = useState<string | null>(null)
  const [addType, setAddType] = useState('')

  // The global toaster can outlive this account and its in-flight requests.
  const notify = useCallback((kind: 'success' | 'error', message: string, duration?: number) => {
    if (active.current) toast[kind](message, { id: 'alerts', duration })
  }, [])

  const loadStatus = useCallback(async () => {
    if (!active.current) return
    try {
      const next = await alertsApi.status()
      setStatus('destinations' in next ? next : null)
    } catch {
      // status is secondary; the page still works without it
    }
  }, [])

  useEffect(() => {
    active.current = true
    ;(async () => {
      try {
        const [sch, cfg] = await Promise.all([alertsApi.schema(), alertsApi.config()])
        if (!active.current) return
        setSchema(sch)
        const d = toDraft(cfg)
        setBaseline(d)
        setDraft(d)
        setAddType(sch[0]?.type || '')
      } catch (err: any) {
        notify('error', err.response?.data?.error || 'Failed to load alert settings')
      } finally {
        setLoading(false)
      }
      loadStatus()
    })()
    return () => {
      active.current = false
      toast.remove('alerts')
    }
  }, [loadStatus, notify])

  const dirty = useMemo(
    () => !!draft && !!baseline && JSON.stringify(saveShape(draft)) !== JSON.stringify(saveShape(baseline)),
    [draft, baseline]
  )

  useRegisterNavigationGuard(dirty ? UNSAVED_WARNING : null)

  const schemaFor = (type: string) => schema.find((s) => s.type === type)

  const browserTimeZone = useMemo(() => {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone
    } catch {
      return ''
    }
  }, [])
  const timeZones = useMemo(() => {
    try {
      return (Intl as any).supportedValuesOf('timeZone') as string[]
    } catch {
      return []
    }
  }, [])

  const update = (fn: (d: Draft) => Draft) => setDraft((d) => (d ? fn(d) : d))
  const updateDest = (key: string, fn: (d: DraftDestination) => DraftDestination) =>
    update((d) => ({ ...d, destinations: d.destinations.map((x) => (x.localKey === key ? fn(x) : x)) }))

  const addDestination = () => {
    const s = schemaFor(addType)
    if (!s) return
    const settings: Record<string, string> = {}
    const secretStates: Record<string, SecretState> = {}
    s.fields.forEach((f) => {
      if (f.secret) secretStates[f.key] = 'unset'
      else if (f.default !== undefined) settings[f.key] = f.default
    })
    update((d) => ({
      ...d,
      destinations: [
        ...d.destinations,
        {
          localKey: nextLocalKey(), id: '', name: s.label, type: s.type, enabled: true, settings, secretStates,
          newSecrets: {}, clearSecrets: [], replacing: {},
        },
      ],
    }))
  }

  const save = async () => {
    if (!draft) return
    const thresholds = parseThresholds(draft.thresholdsText)
    if (!thresholds) {
      notify('error', 'Thresholds must be whole numbers of days between 1 and 365, e.g. 30, 7, 1')
      return
    }
    setSaving(true)
    try {
      const saved = await alertsApi.save({
        enabled: draft.enabled,
        thresholds,
        step_ui_url: draft.step_ui_url,
        trust_ca_root: draft.trust_ca_root,
        time_zone: draft.time_zone,
        destinations: draft.destinations.map((x) => ({
          id: x.id,
          name: x.name,
          type: x.type,
          enabled: x.enabled,
          settings: x.settings,
          secrets: Object.fromEntries(Object.entries(x.newSecrets).filter(([, v]) => v.trim() !== '')),
          clear_secrets: x.clearSecrets,
        })),
      })
      if (!active.current) return
      const d = toDraft(saved)
      setBaseline(d)
      setDraft(d)
      notify('success', 'Alert settings saved')
      loadStatus()
    } catch (err: any) {
      notify('error', err.response?.data?.error || 'Failed to save alert settings')
    } finally {
      setSaving(false)
    }
  }

  const checkNow = async () => {
    setChecking(true)
    try {
      const res = await alertsApi.checkNow()
      notify('success', res.summary, 6000)
    } catch (err: any) {
      notify('error', err.response?.data?.error || 'Check failed')
    } finally {
      setChecking(false)
      loadStatus()
    }
  }

  const test = async (dest: DraftDestination) => {
    setTesting(dest.localKey)
    try {
      await alertsApi.test(dest.id)
      notify('success', `Test alert sent to ${dest.name}`)
    } catch (err: any) {
      notify('error', err.response?.data?.error || 'Test failed', 10000)
    } finally {
      setTesting(null)
      loadStatus()
    }
  }

  if (loading) return <AlertLoading />
  if (!draft || !baseline) return <AlertError />

  return (
    <div className="bg-canvas">
      <div className={`page-shell max-w-4xl ${dirty ? 'pb-28' : ''}`}>
        <header className="page-heading">
          <PageTitle>Certificate Alerts</PageTitle>
        </header>

        <div className="space-y-3">
          {/* Status */}
          <div className="panel">
            <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
              <StatusHeading enabled={baseline.enabled} status={status} pending={draft.enabled} result={status?.last_result} />
              <div className="flex items-center gap-3 shrink-0">
                <button
                  onClick={checkNow}
                  disabled={checking || dirty}
                  title={dirty ? 'Save your changes first' : 'Run a check now (even if alerts are off)'}
                  className="inline-flex items-center px-3 py-2 border border-control shadow-sm text-sm font-medium rounded-md text-body bg-surface hover:bg-canvas disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <RefreshCw className={`h-4 w-4 mr-2 ${checking ? 'animate-spin' : ''}`} />
                  Check now
                </button>
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.enabled}
                  aria-label="Alerts on or off"
                  onClick={() => update((d) => ({ ...d, enabled: !d.enabled }))}
                  className={`relative inline-flex h-6 w-11 shrink-0 rounded-full border-2 border-transparent transition-colors disabled:cursor-not-allowed ${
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
            </div>

            {/* What alerts are currently about */}
            <div className="border-t border-line px-4 py-2.5">
              <h3 className="text-sm font-medium text-ink">Certificates within the alert window</h3>
              {!status || status.upcoming.length === 0 ? (
                <p className="mt-2 text-sm text-subtle">None right now.</p>
              ) : (
                <ul className="mt-2 divide-y divide-line">
                  {status.upcoming.map((u) => (
                    <li key={u.cert_id} className="py-2 flex items-center justify-between text-sm">
                      <span className="font-medium text-ink">{u.cn}</span>
                      <span className={u.expired ? 'text-danger font-semibold' : u.days_left <= 7 ? 'text-danger' : 'text-warning'}>
                        {daysText(u.days_left, u.expired)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* When */}
          <div className="panel">
            <div className="px-4 py-2.5 border-b border-line">
              <h2 className="text-base font-semibold text-ink">When to alert</h2>
            </div>
            <div className="p-4 space-y-3">
              <div>
                <label htmlFor="thresholds" className="block text-sm font-medium text-body">
                  Days before expiry
                </label>
                <input
                  id="thresholds"
                  className={inputClass}
                  value={draft.thresholdsText}
                  onChange={(e) => update((d) => ({ ...d, thresholdsText: e.target.value }))}
                  placeholder="30, 7, 1"
                />
                <p className="mt-1 text-xs text-subtle">
                  One alert as each certificate reaches each of these, plus one when it expires. Renewing a certificate
                  starts its warnings over.
                </p>
              </div>
              <div>
                <label htmlFor="stepuiurl" className="block text-sm font-medium text-body">
                  step-ui address (for links in alerts)
                </label>
                <input
                  id="stepuiurl"
                  className={inputClass}
                  value={draft.step_ui_url}
                  onChange={(e) => update((d) => ({ ...d, step_ui_url: e.target.value }))}
                  placeholder="https://step-ui.example.com"
                />
              </div>
              <div>
                <label htmlFor="timezone" className="block text-sm font-medium text-body">
                  Time zone for dates in alerts
                </label>
                <div className="flex items-center gap-3">
                  <input
                    id="timezone"
                    list="timezones"
                    className={inputClass}
                    value={draft.time_zone}
                    onChange={(e) => update((d) => ({ ...d, time_zone: e.target.value }))}
                    placeholder="UTC (server default)"
                  />
                  {browserTimeZone && draft.time_zone !== browserTimeZone && (
                    <button
                      type="button"
                      onClick={() => update((d) => ({ ...d, time_zone: browserTimeZone }))}
                      className="mt-1 shrink-0 text-sm text-brand hover:underline"
                    >
                      Use {browserTimeZone}
                    </button>
                  )}
                </div>
                <datalist id="timezones">
                  {timeZones.map((tz) => (
                    <option key={tz} value={tz} />
                  ))}
                </datalist>
              </div>
              <label className="flex items-start gap-3">
                <input
                  type="checkbox"
                  className="mt-1 rounded border-control text-brand focus:ring-brand"
                  checked={draft.trust_ca_root}
                  onChange={(e) => update((d) => ({ ...d, trust_ca_root: e.target.checked }))}
                />
                <span>
                  <span className="block text-sm font-medium text-body">Trust this CA&apos;s root for destinations</span>
                  <span className="block text-xs text-subtle">
                    For an ntfy server, MQTT broker or mail server whose certificate was issued by your step-ca.
                    The root is checked against the configured fingerprint.
                    {status?.ca_root_error ? (
                      <span className="block mt-1 text-warning">Last attempt: {status.ca_root_error}</span>
                    ) : null}
                  </span>
                </span>
              </label>
            </div>
          </div>

          {/* Where */}
          <div className="panel">
            <div className="px-4 py-2.5 border-b border-line">
              <h2 className="text-base font-semibold text-ink">Where to send alerts</h2>
              <p className="mt-1 text-sm text-subtle">
                Every enabled destination receives expiry alerts. Choose additional events for each destination below.
                Secrets are stored encrypted and never shown again.
              </p>
            </div>

            <div className="divide-y divide-line">
              {draft.destinations.length === 0 && (
                <p className="px-4 py-3 text-sm text-subtle">No destinations yet.</p>
              )}
              {draft.destinations.map((dest) => {
                const s = schemaFor(dest.type)
                const events = s?.fields.filter((f) => f.key.startsWith('notify_') && f.key !== 'notify_sso') ?? []
                const availability = s?.fields.find((f) => f.key === 'notify_sso')
                const renderField = (f: AlertField) => (
                  <FieldInput
                    key={f.key}
                    field={f}
                    dest={dest}
                    onChange={(fn) => updateDest(dest.localKey, fn)}
                  />
                )
                const ds = status?.destinations.find((x) => x.id === dest.id)
                return (
                  <div key={dest.localKey} className="px-4 py-3">
                    <div className="flex flex-wrap items-center justify-between gap-4">
                      <div className="flex flex-wrap items-center gap-3 min-w-0">
                        <input
                          aria-label="Destination name"
                          className="block w-56 border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm font-medium disabled:bg-canvas"
                          value={dest.name}
                          onChange={(e) => updateDest(dest.localKey, (x) => ({ ...x, name: e.target.value }))}
                        />
                        <span className="inline-flex items-center rounded px-2 py-0.5 text-xs font-medium bg-tint text-brand">
                          {s?.label || dest.type}
                        </span>
                        {!dest.id && <span className="text-xs text-warning">new — not saved yet</span>}
                      </div>
                      <div className="flex items-center gap-4 shrink-0">
                        <label className="flex items-center gap-2 text-sm text-body">
                          <input
                            type="checkbox"
                            className="rounded border-control text-brand focus:ring-brand"
                            checked={dest.enabled}
                            onChange={(e) => updateDest(dest.localKey, (x) => ({ ...x, enabled: e.target.checked }))}
                          />
                          Enabled
                        </label>
                        <button
                          onClick={() => test(dest)}
                          disabled={!dest.id || dirty || testing !== null}
                          title={!dest.id || dirty ? 'Save your changes first' : 'Send a test alert'}
                          className="inline-flex items-center text-sm text-brand hover:underline disabled:text-subtle disabled:cursor-not-allowed"
                        >
                          <Send className={`h-4 w-4 mr-1 ${testing === dest.localKey ? 'animate-pulse' : ''}`} />
                          Test
                        </button>
                        <button
                          onClick={() => {
                            if (confirm(`Remove "${dest.name}"? (Takes effect when you save.)`)) {
                              update((d) => ({ ...d, destinations: d.destinations.filter((x) => x.localKey !== dest.localKey) }))
                            }
                          }}
                          className="text-danger hover:text-danger"
                          title="Remove destination"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </div>

                    {ds && (ds.last_success || ds.last_error) && (
                      <p className="mt-2 text-xs flex items-center gap-1">
                        {ds.last_error ? (
                          <>
                            <XCircle className="h-3.5 w-3.5 text-danger" />
                            <span className="text-danger">
                              Failed {relativeTime(ds.last_error_at)}: {ds.last_error}
                            </span>
                          </>
                        ) : (
                          <>
                            <CheckCircle className="h-3.5 w-3.5 text-success" />
                            <span className="text-subtle">Last delivered {relativeTime(ds.last_success)}</span>
                          </>
                        )}
                      </p>
                    )}

                    {s && <p className="mt-2 text-xs text-subtle">{s.description}</p>}

                    <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-4">
                      {s?.fields.filter((f) => !events.includes(f) && f !== availability && f.key !== 'hide_names').map(renderField)}
                    </div>
                    {events.length > 0 && (
                      <fieldset className="mt-5 border-t border-line">
                        <legend className="pr-3 text-sm font-medium text-ink">Additional certificate events</legend>
                        <p className="mt-1 text-xs text-subtle">
                          Each saved change sends one notification. Failed deliveries are not retried.
                        </p>
                        <div className="mt-3 grid gap-3 sm:grid-cols-4">
                          {events.map(renderField)}
                        </div>
                        <div className="mt-4">
                          {s?.fields.filter((f) => f.key === 'hide_names').map(renderField)}
                        </div>
                      </fieldset>
                    )}
                    {availability && (
                      <fieldset className="mt-5 border-t border-line">
                        <legend className="pr-3 text-sm font-medium text-ink">Service availability</legend>
                        <div className="mt-3">{renderField(availability)}</div>
                        <p className="mt-1 text-xs text-subtle">
                          Send one alert after repeated provider failures spanning at least a minute, then one when verification succeeds.
                          Detection depends on SSO activity. No user details are sent.
                        </p>
                      </fieldset>
                    )}
                  </div>
                )
              })}
            </div>

            <div className="px-4 py-2.5 border-t border-line flex flex-wrap items-center gap-3">
              <select
                aria-label="Destination type"
                value={addType}
                onChange={(e) => setAddType(e.target.value)}
                className="border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
              >
                {schema.map((s) => (
                  <option key={s.type} value={s.type}>
                    {s.label}
                  </option>
                ))}
              </select>
              <button
                onClick={addDestination}
                className="inline-flex items-center px-3 py-2 border border-control shadow-sm text-sm font-medium rounded-md text-body bg-surface hover:bg-canvas"
              >
                <Plus className="h-4 w-4 mr-1" />
                Add destination
              </button>
            </div>
          </div>

          {/* History */}
          <div className="panel">
            <div className="px-4 py-2.5 border-b border-line">
              <h2 className="text-base font-semibold text-ink">Recent expiry alerts</h2>
            </div>
            {!status || status.recent.length === 0 ? (
              <p className="px-4 py-3 text-sm text-subtle">No expiry alerts sent yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table role="table" className="record-table min-w-full divide-y divide-line">
                  <thead className="bg-canvas">
                    <tr>
                      {['Sent', 'Certificate', 'Alert', 'Delivery'].map((h) => (
                        <th scope="col" key={h} className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="bg-surface divide-y divide-line">
                    {status.recent.map((a) => (
                      <tr key={a.id}>
                        <td data-label="Sent" className="px-4 py-2 whitespace-nowrap text-sm text-subtle">{formatDate(a.sent_at)}</td>
                        <td data-label="Certificate" className="px-4 py-2 whitespace-nowrap text-sm font-medium text-ink">{a.cn}</td>
                        <td data-label="Alert" className="px-4 py-2 whitespace-nowrap text-sm">
                          {a.level === 0 ? (
                            <span className="inline-flex items-center text-danger font-semibold">
                              <AlertTriangle className="h-4 w-4 mr-1" /> {levelLabel(a.level)}
                            </span>
                          ) : (
                            <span className="inline-flex items-center text-warning">
                              <Clock className="h-4 w-4 mr-1" /> {levelLabel(a.level)}
                            </span>
                          )}
                        </td>
                        <td data-label="Delivery" className="px-4 py-2 text-sm text-subtle">{a.results}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {status?.key_source && (
            <p className="text-xs text-subtle">Secrets are encrypted with the key from {status.key_source}.</p>
          )}
        </div>
      </div>

      {/* Save bar: appears only with unsaved changes */}
      {dirty && (
        <div className="save-bar fixed bottom-0 inset-x-0 bg-surface border-t border-line shadow-lg">
          <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-3 flex flex-wrap gap-2 items-center justify-between">
            <span className="text-sm text-body">You have unsaved changes.</span>
            <div className="flex gap-3">
              <button
                onClick={() => setDraft(baseline)}
                disabled={saving}
                className="px-4 py-2 border border-control rounded-md text-sm font-medium text-body bg-surface hover:bg-canvas"
              >
                Discard
              </button>
              <button
                onClick={save}
                disabled={saving}
                className="px-4 py-2 rounded-md text-sm font-medium text-white bg-action hover:bg-action-hover disabled:opacity-50"
              >
                {saving ? 'Saving…' : 'Save changes'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

function FieldInput({
  field,
  dest,
  onChange,
}: {
  field: AlertField
  dest: DraftDestination
  onChange: (fn: (d: DraftDestination) => DraftDestination) => void
}) {
  const id = `${dest.localKey}-${field.key}`
  const label = (
    <label htmlFor={id} className="block text-sm font-medium text-body">
      {field.label}
      {field.required && <span className="text-danger"> *</span>}
    </label>
  )
  const help = field.help ? <p className="mt-1 text-xs text-subtle">{field.help}</p> : null

  if (field.secret) {
    const state = dest.clearSecrets.includes(field.key) ? 'unset' : dest.secretStates[field.key] || 'unset'
    const editing = state !== 'set' || dest.replacing[field.key]
    return (
      <div>
        {label}
        {!editing ? (
          <div className="mt-1 flex items-center gap-3">
            <span className="flex-1 px-3 py-2 rounded-md bg-canvas border border-line text-sm text-subtle">
              •••••••• saved
            </span>
            <button
              type="button"
              className="text-sm text-brand hover:underline"
              onClick={() => onChange((x) => ({ ...x, replacing: { ...x.replacing, [field.key]: true } }))}
            >
              Replace
            </button>
            {!field.required && (
              <button
                type="button"
                className="text-sm text-danger hover:text-danger"
                onClick={() => onChange((x) => ({ ...x, clearSecrets: [...x.clearSecrets, field.key] }))}
              >
                Clear
              </button>
            )}
          </div>
        ) : (
          <div className="mt-1 flex items-center gap-3">
            <input
              id={id}
              type="password"
              autoComplete="new-password"
              className="block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm disabled:bg-canvas"
              placeholder={field.placeholder || ''}
              value={dest.newSecrets[field.key] || ''}
              onChange={(e) => onChange((x) => ({ ...x, newSecrets: { ...x.newSecrets, [field.key]: e.target.value } }))}
            />
            {state === 'set' && dest.replacing[field.key] && (
              <button
                type="button"
                className="text-sm text-body hover:text-ink"
                onClick={() =>
                  onChange((x) => {
                    const newSecrets = { ...x.newSecrets }
                    delete newSecrets[field.key]
                    return { ...x, newSecrets, replacing: { ...x.replacing, [field.key]: false } }
                  })
                }
              >
                Cancel
              </button>
            )}
          </div>
        )}
        {dest.secretStates[field.key] === 'undecryptable' && !dest.newSecrets[field.key] && (
          <p className="mt-1 text-xs text-danger">
            Saved, but can&apos;t be decrypted with the current settings key. Re-enter it.
          </p>
        )}
        {help}
      </div>
    )
  }

  const value = dest.settings[field.key] ?? ''
  const set = (v: string) => onChange((x) => ({ ...x, settings: { ...x.settings, [field.key]: v } }))

  if (field.kind === 'checkbox') {
    const checked = (value || field.default || 'false') === 'true'
    return (
      <label className="flex items-start gap-3 sm:col-span-2">
        <input
          id={id}
          type="checkbox"
          className="mt-1 rounded border-control text-brand focus:ring-brand"
          checked={checked}
          onChange={(e) => set(e.target.checked ? 'true' : 'false')}
        />
        <span className="text-sm text-body">{field.label}</span>
      </label>
    )
  }

  if (field.kind === 'select') {
    return (
      <div>
        {label}
        <select id={id} className={inputClass} value={value || field.default || ''} onChange={(e) => set(e.target.value)}>
          {field.options?.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        {help}
      </div>
    )
  }

  return (
    <div>
      {label}
      <input
        id={id}
        type={field.kind === 'number' ? 'number' : 'text'}
        className={inputClass}
        value={value}
        placeholder={field.placeholder || field.default || ''}
        onChange={(e) => set(e.target.value)}
      />
      {help}
    </div>
  )
}
