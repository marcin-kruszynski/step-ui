'use client'

import { isAxiosError } from 'axios'
import { useEffect, useState, type FormEvent } from 'react'
import { certificateApi, type UITLSStatus } from '@/lib/api'
import { useAuth } from '@/contexts/AuthContext'

function choice(days: number) {
  if (days === -1) return 'max'
  return days === 0 ? 'default' : 'custom'
}

export default function UITLSSettings({ initial, canEdit }: { initial: UITLSStatus; canEdit: boolean }) {
  const { admin } = useAuth()
  const [status, setStatus] = useState(initial)
  const [mode, setMode] = useState(choice(initial.days))
  const [days, setDays] = useState(initial.days > 0 ? String(initial.days) : '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const editable = canEdit && status.can_edit
  const requestedDays = mode === 'max' ? -1 : mode === 'default' ? 0 : Number(days)

  useEffect(() => {
    if (!status.pending && !status.error) return
    let cancelled = false
    const refresh = async () => {
      try {
        const { ui_tls } = await certificateApi.getCASettings()
        if (!cancelled && ui_tls) setStatus(ui_tls)
      } catch {
        // Keep the last status across a temporary interruption.
      }
    }
    // A pending operation or persistent error must not keep an idle SSO
    // session alive by generating protected requests indefinitely.
    if (admin?.auth_source === 'oidc') {
      let last = Date.now()
      const onActivity = () => {
        if (document.hidden || Date.now() - last < 5000) return
        last = Date.now()
        void refresh()
      }
      window.addEventListener('keydown', onActivity)
      window.addEventListener('pointerdown', onActivity)
      return () => {
        cancelled = true
        window.removeEventListener('keydown', onActivity)
        window.removeEventListener('pointerdown', onActivity)
      }
    }
    const timer = window.setInterval(() => { void refresh() }, 5000)
    return () => { cancelled = true; window.clearInterval(timer) }
  }, [status.pending, status.error, admin?.auth_source])

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (saving || !editable) return
    setSaving(true)
    setError('')
    try {
      setStatus(await certificateApi.updateUITLS(requestedDays))
    } catch (error: unknown) {
      setError(isAxiosError(error) ? error.response?.data?.error || 'Could not save HTTPS validity.' : 'Could not save HTTPS validity.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <section id="ui-tls" className="panel" aria-labelledby="ui-tls-heading">
      <div className="border-b border-line px-4 py-2.5">
        <h2 id="ui-tls-heading" className="text-base font-semibold text-ink">HTTPS certificate</h2>
        <p className="mt-1 text-sm text-subtle">
          Step UI issues the certificate for <strong>{status.host}</strong> and reloads Caddy automatically.
        </p>
      </div>
      <div className="space-y-3 p-4">
        <p className="text-sm text-body">
          Issued certificate expires <time dateTime={status.not_after}>{new Date(status.not_after).toLocaleString()}</time>.
        </p>
        <p className="text-sm text-subtle" role="status">
          {saving ? 'Saving validity…' : status.error ? status.error :
            status.pending ? 'Issuing a replacement certificate…' : 'Automatic renewal is enabled.'}
        </p>
        {editable && (
          <form onSubmit={save} aria-labelledby="ui-tls-heading" className="space-y-3">
            <div>
              <label htmlFor="ui-tls-validity" className="block text-sm font-medium text-body">Validity</label>
              <select id="ui-tls-validity" name="validity" value={mode} disabled={saving}
                onChange={event => { setMode(event.target.value); setError('') }}
                aria-describedby="ui-tls-help" className="mt-1 block w-full max-w-xs rounded-md border-control text-sm">
                {(status.max_days || mode === 'max') && <option value="max" disabled={!status.max_days}>CA maximum{status.max_days ? ` (${status.max_days} days)` : ' (unavailable)'}</option>}
                <option value="default">CA default</option>
                <option value="custom">Custom validity</option>
              </select>
              <p id="ui-tls-help" className="mt-1 text-sm text-subtle">Saving a new validity issues a replacement for this panel.</p>
            </div>
            {mode === 'custom' && (
              <div>
                <label htmlFor="ui-tls-days" className="block text-sm font-medium text-body">Days</label>
                <input id="ui-tls-days" name="days" type="number" inputMode="numeric" min={1} max={status.max_days ?? 106751}
                  step={1} required value={days} disabled={saving} onChange={event => { setDays(event.target.value); setError('') }}
                  className="mt-1 block w-28 rounded-md border-control text-sm" />
              </div>
            )}
            {error && <p role="alert" className="text-sm text-danger">{error}</p>}
            <button type="submit" disabled={saving || (requestedDays === status.days && !status.error)}
              className="inline-flex items-center rounded-md bg-action px-4 py-2 text-sm font-medium text-white hover:bg-action-hover disabled:opacity-50">
              {saving ? 'Saving…' : 'Save HTTPS validity'}
            </button>
          </form>
        )}
      </div>
    </section>
  )
}
