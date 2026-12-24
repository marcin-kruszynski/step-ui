'use client'

import { useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, History, RefreshCw, Search } from 'lucide-react'
import { PageTitle } from '@/app/navigation'
import api from '@/lib/api'

interface AuditEvent {
  id: number
  timestamp: string
  who: string
  action: string
  result: 'success' | 'failure' | 'recorded'
  reason?: string
  cert_id?: string
  target_user_id?: number
  target_username?: string
  sessions_ended?: number
}

interface AuditPage {
  events: AuditEvent[]
  has_more: boolean
}

const actions = {
  reconcile: 'Reconcile operation',
  metadata: 'Edit inventory details',
  issue: 'Issue certificate', sign: 'Sign CSR', renew: 'Renew certificate', revoke: 'Revoke certificate',
  delivery: 'Key delivery', archive: 'Archive certificate', restore: 'Restore certificate',
  session: 'Sessions', account: 'Accounts', settings: 'Settings', alert: 'Expiry alerts',
}

const labels: Record<string, string> = {
  reconciled: actions.reconcile,
  metadata_updated: actions.metadata,
  issued: actions.issue, issue_failed: actions.issue, signed_csr: actions.sign, sign_failed: actions.sign,
  renewed: actions.renew, renew_failed: actions.renew, revoked: actions.revoke, revoke_failed: actions.revoke,
  delivery_failed: actions.delivery, archived: actions.archive, restored: actions.restore,
  'admin.login': 'Sign in', 'admin.logout': 'Sign out', 'oidc.login': 'Sign in with SSO',
  'oidc.sessions_revoked': 'End SSO sessions', 'oidc.access_revoked': 'SSO access removed',
  'oidc.groups_unconfirmed': 'SSO sessions ended (groups unconfirmed)',
  'oidc.session_ended': 'SSO session ended', 'oidc.role_changed': 'SSO role changed',
  'oidc.verification_unavailable': 'SSO verification unavailable',
  'oidc.verification_recovered': 'SSO verification restored',
  'admin.create': 'Create administrator', 'admin.password_reset': 'Reset password',
  'account.create': 'Create account', 'account.update': 'Update account', 'account.delete': 'Delete account',
  'account.password_change': 'Change password', sso_settings_changed: 'Update SSO settings',
  alerts_settings_changed: 'Update alert settings', ui_tls_validity_updated: 'Update TLS validity',
  expiry_alert: 'Expiry alert',
}

const results = {
  failure: ['Failed', 'bg-danger-soft text-danger'],
  success: ['Success', 'bg-success-soft text-success'],
  recorded: ['Recorded', 'bg-soft text-body'],
}

const pageSize = 25
const initialFilters = { q: '', action: '', result: '', offset: 0 }

function EventTable({ events }: { events: AuditEvent[] }) {
  return <div className="overflow-x-auto" role="region" aria-label="Audit events" tabIndex={0}>
    <table role="table" className="record-table w-full divide-y divide-line text-left text-sm">
      <caption className="sr-only">Audit events, newest first</caption>
      <thead className="bg-canvas text-xs font-medium uppercase tracking-wider text-subtle">
        <tr>{['Time (UTC)', 'Actor', 'Action', 'Result', 'Certificate ID'].map(label =>
          <th key={label} scope="col" className="py-2 font-medium">{label}</th>)}</tr>
      </thead>
      <tbody className="divide-y divide-line">
        {events.map(event => {
          const [result, color] = results[event.result]
          return <tr key={event.id} className="hover:bg-soft">
            <td data-label="Time (UTC)" className="py-3">
              {event.timestamp.startsWith('0001-') ? 'Unknown' :
                <time dateTime={event.timestamp}>{event.timestamp.slice(0, 10)} <span className="text-subtle">{event.timestamp.slice(11, 19)}</span></time>}
            </td>
            <td data-label="Actor" className="py-3 font-medium [overflow-wrap:anywhere]">{event.who || 'Unknown'}</td>
            <td data-label="Action" className="py-3">
              {labels[event.action] || 'Other event'}
              {event.target_user_id && <span className="block text-xs text-subtle [overflow-wrap:anywhere]">
                {event.target_username || 'User'} #{event.target_user_id}
              </span>}
              {event.sessions_ended !== undefined && (
                <span className="block text-xs text-subtle">{event.sessions_ended} {event.sessions_ended === 1 ? 'session' : 'sessions'} ended</span>
              )}
            </td>
            <td data-label="Result" className="py-3">
              <span className={`inline-block rounded-full px-2 py-0.5 text-xs font-semibold ${color}`}>{result}</span>
              {event.reason && <p className="mt-1 text-xs text-subtle">{event.reason}</p>}
            </td>
            <td data-label="Cert. ID" className="py-3 text-xs text-subtle">
              {event.cert_id ? <code className="[overflow-wrap:anywhere]">{event.cert_id}</code> : '—'}
            </td>
          </tr>
        })}
      </tbody>
    </table>
  </div>
}

export default function AuditLog() {
  const [filters, setFilters] = useState(initialFilters)
  const [page, setPage] = useState<AuditPage | null>(null)
  const [failed, setFailed] = useState(false)
  const filtered = !!(filters.q || filters.action || filters.result)
  const loading = !page && !failed

  function load(next = filters) {
    setFailed(false)
    setPage(null)
    setFilters({ ...next })
  }

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    const timer = setTimeout(async () => {
      try {
        const { data } = await api.get<AuditPage>('/api/audit', { params: { ...filters, limit: pageSize }, signal })
        if (!signal.aborted) setPage(data)
      } catch {
        if (!signal.aborted) setFailed(true)
      }
    }, filters.q ? 250 : 0)
    return () => { clearTimeout(timer); controller.abort() }
  }, [filters])

  return <div className="page-shell max-w-7xl">
    <header className="page-heading">
      <PageTitle>Audit Log</PageTitle>
      <div className="flex items-center gap-2">
        <span className="record-count" role="status">
          {page && page.events.length > 0 && `Events ${filters.offset + 1}–${filters.offset + page.events.length}`}
        </span>
        <button className="icon-button" aria-label="Refresh audit log" title="Refresh" disabled={loading}
          onClick={() => load({ ...filters, offset: 0 })}><RefreshCw size={17} aria-hidden="true" /></button>
      </div>
    </header>
    <div className="panel">
      <div className="list-toolbar" role="search" aria-label="Filter audit events">
        <label className="search-field" htmlFor="audit-search">
          <Search size={16} aria-hidden="true" />
          <span className="sr-only">Search by actor, target user or certificate ID</span>
          <input id="audit-search" type="search" placeholder="Actor, user or certificate ID" maxLength={128}
            value={filters.q} onChange={event => load({ ...filters, q: event.target.value, offset: 0 })} />
        </label>
        <select aria-label="Action" value={filters.action} onChange={event => load({ ...filters, action: event.target.value, offset: 0 })}>
          <option value="">All actions</option>
          {Object.entries(actions).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
        <select aria-label="Result" value={filters.result} onChange={event => load({ ...filters, result: event.target.value, offset: 0 })}>
          <option value="">All results</option>
          {Object.entries(results).map(([key, [label]]) => <option key={key} value={key}>{label}</option>)}
        </select>
        <button className="clear-filters" disabled={!filtered} onClick={() => load(initialFilters)}>Clear filters</button>
      </div>
      {loading && <p className="p-8 text-center text-sm text-subtle" role="status">Loading audit events…</p>}
      {failed && <div className="error-panel" role="alert">
        Could not load audit events. <button onClick={() => load()}>Try again</button>
      </div>}
      {page && (page.events.length ? <EventTable events={page.events} /> :
        <div className="p-8 text-center" role="status">
          <History className="mx-auto text-subtle" aria-hidden="true" />
          <h2 className="mt-2 font-semibold">{filtered ? 'No matching events' : 'No audit events yet'}</h2>
          <p className="mt-1 text-sm text-subtle">{filtered ? 'Try another search or clear the filters.' : 'Activity will appear here as it is recorded.'}</p>
        </div>)}
      {(filters.offset > 0 || page?.has_more) && <nav aria-label="Audit pages" className="flex flex-wrap items-center justify-between border-t border-line px-3 py-2 text-sm">
        <button className="clear-filters flex items-center" disabled={loading || !filters.offset}
          onClick={() => load({ ...filters, offset: filters.offset - pageSize })}><ChevronLeft size={16} aria-hidden="true" />Previous</button>
        <span className="record-count">Page {filters.offset / pageSize + 1}</span>
        <button className="clear-filters flex items-center" disabled={!page?.has_more}
          onClick={() => load({ ...filters, offset: filters.offset + pageSize })}>Next<ChevronRight size={16} aria-hidden="true" /></button>
      </nav>}
    </div>
  </div>
}
