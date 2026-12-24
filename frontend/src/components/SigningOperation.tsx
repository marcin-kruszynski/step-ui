'use client'

import { useCallback, useEffect, useEffectEvent, useLayoutEffect, useRef, useState } from 'react'
import Link from 'next/link'
import axios from 'axios'
import { toast } from 'react-hot-toast'
import { useAuth } from '@/contexts/AuthContext'
import { certificateApi } from '@/lib/api'
import { type Operation, mergeStatus, operationFailure, operationHeaders, operationSlot, unresolved } from '@/lib/operation'

function recognizedOperation(operation: Operation) {
  return typeof operation.key === 'string' && operation.key.length > 0 &&
    ['processing', 'unknown', 'rejected', 'signed', 'inventory_failed', 'delivery_failed', 'completed'].includes(operation.state)
}

export function useSigningOperation(form: string, discardFiles?: () => void) {
  const discard = useEffectEvent(() => discardFiles?.())
  // The lookup key may be an alias of the operation number returned by the API.
  const lookup = useRef<{
    slot: string, key: string, conflict?: boolean, successToast?: string
    original?: string
    settledRead?: number
  } | null>(null)
  const { admin, verifySigning, watchSigning } = useAuth()
  useLayoutEffect(watchSigning, [watchSigning])
  const scope = admin?.operation_scope
  const session = admin?.operation_session
  const slot = scope && operationSlot(scope, form)
  const [operation, setOperation] = useState<Operation>()
  const [notice, setNotice] = useState('')
  const [ready, setReady] = useState(false)
  const [checking, setChecking] = useState(false)
  const generation = useRef(0)
  const busy = useRef(false)
  const reading = useRef(0)
  // Decisions and reads belong to a session. An already dispatched POST
  // belongs to the mounted owner, CA, form and operation key.
  const dispatched = useRef<string | null>(null)
  useLayoutEffect(() => {
    return () => { dispatched.current = null }
  }, [slot])

  const verify = useCallback(() => verifySigning(scope, session), [scope, session, verifySigning])
  const [readCount, setReadCount] = useState(0)
  const [newRequest, setNewRequest] = useState(false)

  const check = useCallback(async (key: string) => {
    if (!session) return
    const version = generation.current
    const target = lookup.current
    const read = ++reading.current
    const current = () => version === generation.current && read === reading.current
    setChecking(true)
    setNotice('')
    try {
      if (!await verify() || !current()) return
      const result = await certificateApi.operationStatus(operationHeaders(key, session))
      if (!result || !recognizedOperation(result)) throw new Error('Missing status')
      if (!target || target !== lookup.current || version !== generation.current) return
      // POST completion invalidates its outstanding read. Only that read's
      // conflict may cross the boundary, and only until another read starts.
      if (!current()) {
        if (!result.serial_conflict || target.settledRead !== read || reading.current !== read + 1) return
        // Without a confirmed original the local key may be an alias. The GET
        // sent under that key and session can establish the original.
        if (target.original ? result.key !== target.original : key !== target.key) return
      }
      target.original ??= result.key
      if (result.serial_conflict) {
        target.conflict = true
        if (target.successToast) toast.remove(target.successToast)
        target.successToast = undefined
      }
      setOperation(old => old && mergeStatus(old, result))
    } catch {
      if (current()) {
        setOperation(old => old && mergeStatus(old))
        setNotice('Could not verify the status. A missing record does not rule out a signature.')
      }
    } finally {
      if (current()) {
        setChecking(false)
        setReadCount(count => count + 1)
      }
    }
  }, [session, verify])

  const invalidate = useCallback(() => { generation.current++ }, [])
  useLayoutEffect(() => {
    invalidate()
    const previous = lookup.current
    function resetResult() {
      if (previous) discard()
      lookup.current = null
      dispatched.current = null
      setOperation(undefined)
    }
    busy.current = false
    setNewRequest(false)
    setReady(false)
    setChecking(false)
    setNotice('')
    if (!slot || !session) {
      resetResult()
      setNotice('Cannot verify your account. Reload before submitting.')
      return
    }
    try {
      const key = window.sessionStorage.getItem(slot)
      if (!key || previous?.slot !== slot || previous.key !== key) resetResult()
      if (key) {
        lookup.current ??= { slot, key }
        busy.current = dispatched.current === key
        setOperation(old => old ?? { key, state: 'unknown' })
        void check(key)
      }
      setReady(true)
    } catch {
      // An unreadable slot does not establish a change of operation. Keep
      // the mounted result and any pending delivery, but leave writes locked.
      if (previous?.slot !== slot || (dispatched.current && dispatched.current !== previous.key)) {
        resetResult()
      } else {
        busy.current = dispatched.current !== null
      }
    }
    const onReturn = () => {
      if (!document.hidden) void verify().catch(() => setNotice('Cannot verify your session. Check the connection.'))
    }
    document.addEventListener('visibilitychange', onReturn)
    window.addEventListener('pageshow', onReturn)
    return () => {
      invalidate()
      document.removeEventListener('visibilitychange', onReturn)
      window.removeEventListener('pageshow', onReturn)
    }
  }, [slot, session, verify, check, invalidate])

  const needsDecision = !newRequest && (operation?.state === 'completed' || operation?.state === 'delivery_failed')
  const blocked = !ready || !!operation && unresolved(operation.state)
  async function begin() {
    if (!slot || !session || blocked || needsDecision || busy.current) return
    busy.current = true
    const version = ++generation.current
    const current = () => version === generation.current
    setChecking(false)
    setNotice('')
    try {
      if (!await verify() || !current()) {
        if (current()) busy.current = false
        return
      }
      setNewRequest(false)
      const storageKey = slot
      const bytes = crypto.getRandomValues(new Uint8Array(16))
      const key = 'ui.' + Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
      window.sessionStorage.setItem(slot, key)
      lookup.current = { slot, key }
      dispatched.current = key
      setOperation({ key, state: 'processing' })
      function finish(result: Operation, original?: string) {
        if (dispatched.current !== key) return false
        if (lookup.current) {
          lookup.current.settledRead = result.state === 'rejected' ? undefined : reading.current
          // The local fallback in an uncertain result is only a lookup key.
          lookup.current.original ??= original
          if (lookup.current.original) result = { ...result, key: lookup.current.original }
          if (result.serial_conflict) lookup.current.conflict = true
        }
        dispatched.current = null
        setNewRequest(false)
        busy.current = false
        reading.current++
        setChecking(false)
        setNotice('')
        setOperation(old => old ? mergeStatus(old, result) : result)
        return true
      }
      return {
        headers: operationHeaders(key, session),
        success(response: { operation?: Operation, certificate?: { serial: string, id: string } }, message: string) {
          if (response?.operation && recognizedOperation(response.operation)) {
            finish(response.operation, response.operation.key)
            return false
          }
          if (response?.operation || !response?.certificate?.id) {
            finish({ key, state: 'unknown' })
            return false
          }
          if (!finish({ key, state: 'completed', serial: response.certificate.serial, certificate_id: response.certificate.id }, key)) return false
          if (lookup.current && !lookup.current.conflict) lookup.current.successToast = toast.success(message)
          return true
        },
        failure(error: unknown) {
          const response = axios.isAxiosError(error) ? error.response : undefined
          const result = operationFailure(key, response)
          if (result.state === 'rejected' && dispatched.current === key && !lookup.current?.conflict) {
            try { window.sessionStorage.removeItem(storageKey) } catch { /* Keep the refusal visible here. */ }
          }
          // Replays carry operation metadata. Direct signing failures belong
          // to this submission even when the returned leaf is unverified.
          const direct = result.state === 'inventory_failed' || result.state === 'delivery_failed' ||
            (response?.data?.code === 'unknown' && response.headers?.['x-step-operation'] === 'unknown' &&
              typeof result.serial === 'string' && result.serial.length > 0)
          return finish(result, direct ? key : undefined) && !lookup.current?.conflict && result.state
        },
      }
    } catch {
      if (current()) {
        busy.current = false
        setNotice('Request not sent. Check your session, connection and browser storage.')
      }
    }
  }

  const storageLocked = !!slot && !!session && !ready
  return { begin, blocked, operation, checking, check, readCount, needsDecision,
    notice: storageLocked ? 'Session storage is unavailable. New requests are blocked. Save any open files before leaving.' : notice,
    startNew: () => { if (ready && !busy.current) setNewRequest(true) } }
}

export function SigningStatus({ flow, kind, filesOpen = false, awaitingFiles = false, detailed = false, readOnly = false }: {
  flow: ReturnType<typeof useSigningOperation>
  kind: 'issue' | 'renew' | 'csr'
  filesOpen?: boolean
  awaitingFiles?: boolean
  detailed?: boolean
  readOnly?: boolean
}) {
  const { operation: op, checking, notice } = flow
  const region = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!flow.readCount || !region.current || document.activeElement !== document.body) return
    region.current.focus({ preventScroll: true })
    region.current.scrollIntoView({ block: 'nearest' })
  }, [flow.readCount])
  if (!op && !notice) return null
  return <div ref={region} tabIndex={-1} role="region" aria-live="polite" aria-label="Signing status" className="panel my-3 space-y-2 p-4 text-sm text-body [overflow-wrap:anywhere]">
    {op && <>
      <h2 className="font-semibold text-ink">Operation <code>{op.key}</code></h2>
      <a className="inline-block text-brand underline" href="/inventory/operations" target="_blank" rel="noopener noreferrer">Check Operations in a new tab</a>
      {(filesOpen || awaitingFiles) && <p>Keep this tab open until you save your files.</p>}
      {op.state === 'processing' && <p>Processing. Check the status of this operation.</p>}
      {op.state === 'unknown' && op.serial && <p>Unverified serial <code>{op.serial}</code>. Do not revoke by this number alone.</p>}
      {op.serial_conflict && <p role="alert" className="font-semibold text-danger">Serial conflict. Do not install, revoke or sign again. Ask the CA administrator to verify the result.</p>}
      {!detailed && op.state === 'unknown' && <div role="alert">
        <strong className="text-danger">Outcome unknown. {kind === 'csr' ? 'Do not sign again' : 'Do not issue again'}.</strong>
        <p>Check <Link className="underline" href="/inventory">Inventory</Link> and ask the CA administrator to verify the result.</p>
        {kind !== 'csr' && <p>Verify the issuer and public key before any action.
          {kind === 'renew' && ' Leave a working original in place.'}</p>}
      </div>}
      {op.state === 'rejected' && <p>Signing did not start. {op.message || 'Check the request and submit again.'}</p>}
      {!detailed && op.serial && ['signed', 'inventory_failed', 'delivery_failed', 'completed'].includes(op.state) && <p>{kind === 'renew' ? 'Replacement serial' : 'Signed certificate serial'} <code>{op.serial}</code></p>}
      {op.certificate_id && <Link target="_blank" rel="noopener noreferrer" className="inline-block text-brand underline" href={'/inventory?record=' + encodeURIComponent(op.certificate_id)}>View Inventory record</Link>}
      {kind === 'renew' && !detailed && op.state !== 'unknown' && op.state !== 'rejected' &&
        <p>Reissue leaves the original unchanged. Keep a working original in place.</p>}
      {op.state === 'signed' && <p>Signature confirmed. Check status for the Inventory result before taking further action.</p>}
      {!detailed && op.state === 'inventory_failed' && <p role="alert">Inventory save failed. Check Operations and verify the result with the CA. Do not retry. {kind === 'csr' ? 'The key stays with the CSR creator. Review missing metadata in Operations.' : 'Only if the key is lost, revoke the verified new serial.'}</p>}
      {!detailed && op.state === 'delivery_failed' && <p role="alert">{op.reconciled ? 'Metadata restored in Inventory. The bundle is unavailable here. Only if the key is lost, revoke the verified new serial.' : 'Key bundle unavailable. Revoke the new serial in Inventory before retrying.'}</p>}
      {op.state === 'completed' && awaitingFiles && <p>Signing confirmed. Keep this page open while the original response is arriving.</p>}
      {op.state === 'completed' && !awaitingFiles && !filesOpen && <p>Issuance confirmed. {kind === 'csr' ? 'Check Inventory for retained public files.' : 'The bundle cannot be retrieved from this status. If the private key is lost, revoke the new serial in Inventory.'}</p>}
      {op.state !== 'rejected' && <button type="button" className="record-action block border border-control" disabled={checking}
        onClick={() => void flow.check(op.key)}>{checking ? 'Checking…' : 'Check status'}</button>}
      {flow.needsDecision && !awaitingFiles && !readOnly && <button type="button" className="record-action block border border-control"
        disabled={checking || flow.blocked} onClick={() => {
          flow.startNew()
          document.getElementById(kind === 'csr' ? 'csr_pem' : 'cn')?.focus()
        }}>Start a new request</button>}
      {op.state === 'unknown' && <p>For an unrelated request, open a separate tab. Keep this operation number for verification.</p>}
    </>}
    {notice && <p role="alert">{notice}</p>}
  </div>
}
