'use client'

import { useEffect, useRef, useState } from 'react'
import Link from 'next/link'
import { PageTitle } from '@/app/navigation'
import { useAuth } from '@/contexts/AuthContext'
import api from '@/lib/api'
import type { Operation } from '@/lib/operation'

type Case = Operation & {
  id: string
  kind: 'issue' | 'renew' | 'csr' | 'revoke'
  version: string
  created_at: string
  updated_at: string
  previous_serial: string
  previous_id: string
  target_id: string
  evidence: '' | 'verified_leaf' | 'confirmed_revocation'
  repairable: boolean
  reconciled: boolean
  authority: string
  public_key_sha256?: string
  issuer_sha256?: string
  leaf_sha256?: string
  intent?: string
  cn?: string
  expires?: string
  requested_days?: number
  key_type?: string
  sans?: string
  delivery: string
  response_attempted: boolean
}
type Result = { operations: Case[], repairs_enabled: boolean, busy: boolean }
const kinds = { issue: 'Issue', renew: 'Reissue', csr: 'Sign CSR', revoke: 'Revoke' }

function outcome(o: Case) {
  if (o.serial_conflict) return 'Serial conflict · Check with CA'
  if (o.reconciled) return 'Reconciled'
  if (o.state === 'processing') return 'Processing'
  if (o.state === 'rejected') return o.kind === 'revoke' ? 'Stopped before revocation' : 'Stopped before signing'
  if (o.state === 'unknown') return 'Check with CA'
  if (o.state === 'completed') return 'Recorded'
  if (o.state === 'delivery_failed') return 'Key unavailable'
  if (o.kind === 'revoke') return 'CA confirmed revocation, check local status'
  if (!o.evidence) return 'Check with CA'
  return 'Issued, missing from inventory'
}

function Detail({ label, value }: { label: string, value?: string }) {
  return <div className="min-w-0">
    <dt className="text-subtle">{label}</dt>
    <dd><code className="select-all text-ink">{value || 'Unavailable'}</code></dd>
  </div>
}

function CaseDetails({ o, submit, pending }: { o: Case, submit: (reason: string) => void, pending: boolean }) {
  const [reason, setReason] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const revoke = o.kind === 'revoke'
  const serverKey = !revoke && o.kind !== 'csr'
  const missing = o.state === 'signed' || o.state === 'inventory_failed'
  const effect = revoke ? 'Mark this record revoked' : 'Add missing metadata to Inventory'
  return <div className="space-y-4 border-t border-control p-4">
    <dl className="grid gap-3 sm:grid-cols-2">
      <Detail label="Operation number" value={o.key} />
      <Detail label="Case ID" value={o.id} />
      <Detail label="Last updated" value={new Date(o.updated_at).toLocaleString()} />
      <Detail label="Evidence" value={o.evidence === 'verified_leaf' ? 'CA chain and request key verified'
        : o.evidence === 'confirmed_revocation' ? 'CA revocation confirmed for verified certificate' : 'No verified recovery proof'} />
      <Detail label="Inventory" value={o.certificate_id || o.target_id || 'No linked record'} />
      <Detail label="CA root SHA-256" value={o.authority} />
      {o.evidence && <>
        <Detail label="Requested names" value={o.sans && o.sans !== 'null' ? o.sans : 'No additional names'} />
        <Detail label="Requested validity" value={o.requested_days ? o.requested_days + ' days' : 'CA default'} />
        {o.key_type && <Detail label="Key type" value={o.key_type} />}
        <Detail label="Issuer SHA-256" value={o.issuer_sha256} />
        <Detail label="Public key SHA-256" value={o.public_key_sha256} />
        <Detail label="Certificate SHA-256" value={o.leaf_sha256} />
        <Detail label="Operation intent SHA-256" value={o.intent} />
        <Detail label="Expires" value={o.expires && new Date(o.expires).toLocaleString()} />
      </>}
    </dl>
    {serverKey && o.state !== 'rejected' && <p>
      {o.delivery === 'prepared' ? 'Bundle prepared.' : o.delivery === 'failed' || o.state === 'delivery_failed' && !o.reconciled
        ? 'Bundle preparation failed.' : 'Preparation unconfirmed.'}{' '}
      {o.response_attempted ? 'Response attempted.' : 'No recorded delivery attempt.'} Receipt and installation unknown.
      Keep the original tab open until you save the bundle. This page cannot recover a private key.
    </p>}
    {o.kind === 'csr' && <p>The private key stays with the CSR creator. Receipt and installation unknown.</p>}
    {o.kind === 'renew' && <p>Leave a working original in place. Reissue does not revoke it.</p>}
    {o.serial_conflict ? <p role="alert">Do not retry or revoke by serial. Ask the CA administrator to compare the certificates and keys.</p>
      : o.state === 'processing' ? <p>Wait for the original request and refresh this list.</p>
      : o.state === 'rejected' ? <p>Correct the request before starting a new operation.</p>
        : o.state === 'unknown' || missing && !o.repairable
          ? <p role="note">Do not retry. Check with the CA administrator. Verify the issuer, full serial, public key and request before taking action.</p>
          : revoke ? <p>Do not send another revocation. Check the record in Inventory or Archive.</p>
            : serverKey && <p>If the key is lost, verify and revoke only the new serial <code>{o.serial}</code> in Inventory. If missing, contact the issuing CA.</p>}
    {o.certificate_id && <Link className="record-action text-brand underline" href={'/inventory?record=' + encodeURIComponent(o.certificate_id)}>View Inventory record</Link>}
    {o.repairable && <fieldset className="min-w-0 space-y-3 rounded-lg border border-control p-3" disabled={pending}>
      <legend className="font-semibold">{effect}</legend>
      <p>One audit event. No CA call, file recovery, delivery or notification. Existing descriptions stay unchanged.</p>
      <label className="block">Reason for repair (your declaration)
        <select className="mt-1 block w-full" value={reason} onChange={e => { setReason(e.target.value); setConfirmed(false) }}>
          <option value="">Select a reason</option>
          <option value="interrupted_write">Interrupted write</option>
          <option value="storage_failure">Storage failure</option>
          <option value="audit_failure">Audit failure</option>
        </select>
      </label>
      <label className="flex items-start gap-2 py-2">
        <input type="checkbox" disabled={!reason} checked={confirmed} onChange={e => setConfirmed(e.target.checked)} />
        <span className="min-w-0">I verified the evidence for {revoke ? 'revoked' : 'new'} serial <code>{o.serial}</code> and confirm this local change.</span>
      </label>
      <button className="record-action border border-control font-semibold text-brand disabled:opacity-50" type="button"
        disabled={!reason || !confirmed || pending} onClick={() => submit(reason)}>{effect}</button>
    </fieldset>}
  </div>
}

function Journal({ marker }: { marker: string }) {
  const [result, setResult] = useState<Result>()
  const [query, setQuery] = useState('')
  const [revision, setRevision] = useState(0)
  const [notice, setNotice] = useState('')
  const [pending, setPending] = useState(false)
  const writing = useRef(false)
  const feedback = useRef<HTMLParagraphElement>(null)
  useEffect(() => {
    const controller = new AbortController()
    api.get<Result>('/api/operations', { headers: { 'X-Step-Session': marker }, signal: controller.signal })
      .then(({ data }) => { if (!controller.signal.aborted) setResult(data) })
      .catch(() => { if (!controller.signal.aborted) setNotice('Cannot verify Operations. Check your session and refresh. Do not repeat the original request.') })
    return () => controller.abort()
  }, [marker, revision])

  function refresh(message: string) {
    setResult(undefined)
    setNotice(message)
    setRevision(n => n + 1)
  }

  async function repair(o: Case, reason: string) {
    if (writing.current || !o.repairable) return
    writing.current = true
    setPending(true)
    try {
      await api.post('/api/operations/' + encodeURIComponent(o.id) + '/reconcile',
        { reason, version: o.version, evidence: o.evidence, confirm: true }, { headers: { 'X-Step-Session': marker } })
      setQuery('')
      refresh('Inventory updated for serial ' + o.serial + '. Check the reconciled record below.')
    } catch {
      refresh('Repair unconfirmed. Review the current state before making another decision.')
    } finally {
      writing.current = false
      setPending(false)
      feedback.current?.focus()
    }
  }

  const rows = result?.operations.filter(o => [o.key, o.cn, o.serial, o.previous_serial, kinds[o.kind], outcome(o)]
    .some(value => value?.toLowerCase().includes(query.trim().toLowerCase())))
  return <>
    <div className="my-4 flex flex-wrap items-end gap-3">
      <label className="min-w-0 flex-1">Search your operations
        <input className="mt-1 block w-full" type="search" value={query} onChange={e => setQuery(e.target.value)} placeholder="Name, serial, action or state" />
      </label>
      <button className="record-action border border-control" disabled={pending} onClick={() => refresh('')}>Refresh</button>
    </div>
    <p ref={feedback} tabIndex={-1} role="status" className="mb-3 font-medium">{pending ? 'Updating Inventory…' : notice || (!result ? 'Loading operations…' : '')}</p>
    {result && !result.repairs_enabled && <p>Local repairs are disabled. History and replay protection remain available.</p>}
    {result?.busy && <p>Repair unavailable while work is in progress or exclusive access is unavailable. Refresh to check again.</p>}
    {rows?.length === 0 && <p>No matching operations. A missing entry cannot establish a CA outcome.</p>}
    {rows?.map(o => <details className="panel mb-3" key={o.id + o.version}>
      <summary className="cursor-pointer p-4">
        <strong>{kinds[o.kind]} · {outcome(o)}</strong> {o.cn && <bdi>{o.cn}</bdi>}
        <time className="block text-subtle">{new Date(o.created_at).toLocaleString()}</time>
        <span className="mt-2 grid gap-2 sm:grid-cols-2">
          <span>{o.kind === 'revoke' ? 'Revocation target' : o.state === 'unknown' || o.serial_conflict ? 'Unverified serial' : 'New serial'} <code className="block font-semibold">{o.serial || 'Unknown'}</code></span>
          {o.kind === 'renew' && <span>Original serial <code className="block">{o.previous_serial || 'Unknown'}</code></span>}
        </span>
      </summary>
      <CaseDetails o={o} pending={pending} submit={reason => void repair(o, reason)} />
    </details>)}
  </>
}

export default function Operations() {
  const { admin } = useAuth()
  const marker = admin?.operation_session
  return <div className="page-shell max-w-4xl text-sm text-body [overflow-wrap:anywhere]">
    <header className="page-heading"><PageTitle>Operations</PageTitle><Link href="/inventory" className="text-brand underline">Inventory</Link></header>
    <p>Your operations for this CA, newest first. Expand an entry to review evidence and available actions.</p>
    {admin?.role === 'admin' && marker ? <Journal key={marker} marker={marker} /> : <p>Administrator session required.</p>}
  </div>
}
