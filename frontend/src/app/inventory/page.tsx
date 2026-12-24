'use client'

import { PageTitle } from '@/app/navigation'

import Modal from '@/components/Modal'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.

import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { certificateApi, Certificate } from '@/lib/api'
import { formatCertificateSerial, formatDate, formatDaysLeft, getExpiryStatus } from '@/lib/utils'
import { CheckCircle, Clock, Search, ArrowDown, ArrowUp, ArrowUpDown, X } from 'lucide-react'
import { toast } from 'react-hot-toast'
import Link from 'next/link'
import { rejectInventoryAccount, useInventoryAccount } from '@/lib/inventory-account'
import { useAuth } from '@/contexts/AuthContext'

const columns = [
  { key: 'cn', label: 'Certificate' },
  { key: 'status', label: 'Status' },
  { key: 'not_after', label: 'Expires' },
  { key: 'days_left', label: 'Days left' },
  { key: 'created_at', label: 'Created' },
] as const

type SortColumn = typeof columns[number]['key']
type SortDirection = 'ascending' | 'descending'
type RowAction = { success: string; revokedId?: string }
type LoadFocus = { target: 'row'; revokedId?: string } | { target: 'retry' | 'search' | 'heading' }
const inventoryDay = new Intl.DateTimeFormat('en-US', { year: 'numeric', month: 'short', day: 'numeric' })
const inventoryTime = new Intl.DateTimeFormat('en-US', { hour: '2-digit', minute: '2-digit' })

function InventoryDate({ value }: { value: string }) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return formatDate(date)

  return <time dateTime={value} className="tabular-nums">
    <span className="inline-block whitespace-nowrap">{inventoryDay.format(date)}</span>{' '}
    <span className="inline-block whitespace-nowrap">{inventoryTime.format(date)}</span>
  </time>
}

function recordedStatus(cert: Certificate) {
  if (cert.status !== 'active') return cert.status
  return cert.key_delivery === 'failed' ? 'Active in Inventory' : 'Active'
}

// Match the API's Unicode code point limits. HTML maxLength counts UTF-16 units.
function textError(label: string, value: string, limit = 256, bomHint = 'Remove it before saving.') {
  if (value.includes('\uFEFF')) return `${label} contains an invisible character (U+FEFF). ${bomHint}`
  let count = 0
  for (const point of value) {
    if (++count > limit) return `${label} allows up to ${limit} Unicode code points. Shorten the text to continue.`
    if (/[\p{Cc}\p{Cs}]/u.test(point)) return `${label} contains an invalid or control character.`
  }
  return ''
}

function filterTextError(label: string, value: string, limit?: number) {
  return textError(label, value, limit, 'Remove it or use Clear filters.')
}

function metadataError(form: HTMLFormElement) {
  for (const name of ['inventory_owner', 'service'] as const) {
    const field = form.elements.namedItem(name) as HTMLInputElement
    const message = textError(name === 'inventory_owner' ? 'Owner' : 'Service', field.value)
    if (message) return { name, message }
  }
}

const accountChanged = 'Account changed. Reload Inventory in the correct account before editing.'
const readOnlyWarning = 'Account changed. Inventory is read-only. Reload Inventory in the correct account.'
const pageSize = 50
const emptyFilters = { q: '', status: '', owner: '', service: '', source: '', expires_in: 0 }
const initialQuery = { ...emptyFilters, offset: 0, column: 'created_at' as SortColumn, direction: 'descending' as SortDirection }
type Query = typeof initialQuery
type Page = Awaited<ReturnType<typeof certificateApi.listCertificates>>

function description({ version, inventory_owner, service }: Certificate) {
  return { version, inventory_owner, service }
}

type EditResult = { archiveConflict?: boolean, uncertain?: boolean, conflict: boolean, current: Certificate, message: string, filters: Query }

function editNotice(edit: EditResult, query: Query, page?: Page) {
  const { current } = edit
  if (!page) return edit.message
  if (current.archived_at) return edit.message + ' This record is in Archive.'
  const message = edit.archiveConflict ? edit.message + ' This record is back in Inventory.' : edit.message
  if (Object.keys(emptyFilters).some(key => query[key as keyof Query] !== edit.filters[key as keyof Query])) return message
  if (page.certificates.some(row => row.id === current.id)) return message

  const clear = ' Clear filters to find it.'
  if (query.status && current.status !== query.status) {
    return message + ` This certificate is now ${current.status} and no longer matches the ${query.status} status filter.` + clear
  }
  if (query.expires_in && current.status === 'expired') {
    return message + ' This certificate has expired and is outside the selected expiry window.' + clear
  }

  if (current.unmatched_filters?.length) {
    const names = current.unmatched_filters.map(name => name === 'owner' ? 'Owner' : 'Service')
    return message + ` This record no longer matches the ${names.join(' and ')} filter${names.length > 1 ? 's' : ''}.` + clear
  }

  const filters = [
    query.owner && 'Owner', query.service && 'Service', query.expires_in && 'expiry window',
    query.status && 'status', query.source && 'Source', query.q && 'search',
  ].filter(Boolean).join(', ')
  if (query.offset > 0 || page.has_more) {
    return message + ' This record is no longer on this page. It may have moved to another page.' +
      (filters ? ` Check the active filters (${filters}) or use Clear filters.` : '')
  }
  return message + (filters
    ? ` This record no longer matches the current filters (${filters}).` + clear
    : ' This record is missing from the current list.')
}

// A separate instance per selection keeps late clipboard results out of the next dialog.
function SerialCopy({ serial }: { serial: string }) {
  const [state, setState] = useState<'idle' | 'copying' | 'copied' | 'failed'>('idle')
  const code = useRef<HTMLElement>(null)

  async function copy() {
    if (state === 'copying') return
    setState('copying')
    try {
      await window.navigator.clipboard.writeText(serial)
      setState('copied')
    } catch {
      // Older browsers can copy a selection inside the modal. Never move
      // selection or focus to another dialog after a delayed rejection.
      if (!code.current) return
      try {
        const selection = window.getSelection()
        selection?.selectAllChildren(code.current)
        if (selection?.toString() === serial && document.execCommand('copy')) {
          selection.removeAllRanges()
          setState('copied')
          return
        }
      } catch {
        // Keep the serial available for manual copying.
      }
      setState('failed')
    }
  }

  return <>
    <code ref={code}>{serial}</code>
    <button className="record-action text-brand" aria-disabled={state === 'copying'} onClick={copy}>Copy</button>
    <span aria-live="polite" aria-atomic="true" className={state === 'failed' ? 'text-sm text-danger' : 'text-sm text-success'}>
      {state === 'copying' && 'Copying…'}
      {state === 'copied' && 'Serial copied.'}
      {state === 'failed' && 'Copy failed. Select the serial and copy it manually.'}
    </span>
  </>
}

function sourceLabel(cert: Certificate) {
  return cert.source === 'step_ui' ? 'Step UI' : 'Source unknown'
}

function revocationAdvice(cert: Certificate, canEdit: boolean) {
  if (cert.serial_conflict) return 'Serial conflict. Check with the CA administrator before any action.'
  if (cert.status !== 'active') return null
  if (canEdit && !cert.serial) {
    return cert.key_delivery === 'failed'
      ? 'Find the serial in Step CA and use the step CLI to revoke this certificate promptly.'
      : 'Revocation needs a serial number. Identify the certificate in Step CA and use its serial with the step CLI to revoke it.'
  }
  if (cert.key_delivery !== 'failed') return null
  if (!canEdit) return cert.serial
    ? 'Contact an administrator with this serial.'
    : 'Contact an administrator to identify the certificate.'
  return cert.key_strategy === 'server'
    ? 'Revoke this serial promptly. Reissue leaves the original active.'
    : 'Revoke this serial promptly.'
}

export default function Inventory() {
  const { admin } = useAuth()
  const isAdmin = admin?.role === 'admin'
  const [revocationNotice, setRevocationNotice] = useState('')
  const [query, setQuery] = useState(initialQuery)
  const [result, setResult] = useState<{ query: Query, page?: Page, failedIds?: Set<string> }>()
  // A dialog or filter change can retire the notice, but cannot undo a confirmed version.
  const confirmed = useRef(new Map<string, ReturnType<typeof description>>())
  const [formBase, setFormBase] = useState<Certificate | null>(null)
  const [edit, setEdit] = useState<EditResult>()
  const latestEdit = useRef(edit)
  useLayoutEffect(() => { latestEdit.current = edit }, [edit])
  // Live certificate state can advance independently of the version the draft was based on.
  const selectedCert = edit && edit.current.id === formBase?.id ? edit.current : formBase
  const newer = (selectedCert?.version ?? 0) > (formBase?.version ?? 0)
  const firstHeading = useRef<HTMLButtonElement>(null)
  const serial = selectedCert && formatCertificateSerial(selectedCert)
  const [savingId, setSavingId] = useState<string>()
  const saving = !!savingId && savingId === selectedCert?.id
  const [editorId, setEditorId] = useState<number>()
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get('record')
    if (!id || !/^[a-f0-9-]{36}$/i.test(id)) return
    const controller = new AbortController()
    const cancel = () => controller.abort()
    window.addEventListener('pointerdown', cancel)
    window.addEventListener('keydown', cancel)
    certificateApi.getCertificate(id, controller.signal).then(({ certificate }) => {
      if (controller.signal.aborted || certificate.id !== id) return
      setEditorId(isAdmin ? admin.id : undefined)
      setFormBase(certificate)
    }).catch(() => {
      if (!controller.signal.aborted) toast.error('Could not open the requested Inventory record.')
    })
    return () => {
      cancel()
      window.removeEventListener('pointerdown', cancel)
      window.removeEventListener('keydown', cancel)
    }
  }, [admin, isAdmin])
  const [failure, setFailure] = useState<{ id: string, message: string }>()
  const { staleAccount, accountWarning } = useInventoryAccount(admin)
  const canEdit = isAdmin && !staleAccount
  const blockedEditor = !!formBase && editorId !== undefined && (admin?.id !== editorId || staleAccount)
  const saveError = blockedEditor ? (staleAccount ? readOnlyWarning : accountChanged) : failure?.id === selectedCert?.id ? failure?.message : undefined
  const page = result?.query === query ? result.page : undefined
  const detailFailed = !!edit && result?.query === query && result.failedIds?.has(edit.current.id)
  const [fieldError, setFieldError] = useState<ReturnType<typeof metadataError>>()
  const searchError = filterTextError('Search', query.q, 1024)
  const ownerError = filterTextError('Owner', query.owner)
  const serviceError = filterTextError('Service', query.service)
  const filterError = [searchError, ownerError, serviceError].filter(Boolean).join(' ')
  const notice = edit && editNotice(edit, query, detailFailed ? undefined : page)
  const dialogNotice = edit?.current.id === selectedCert?.id ? notice : undefined
  const filtered = Boolean(filterError || query.q.trim() || query.status || query.owner.trim() || query.service.trim() || query.source || query.expires_in)
  const [refreshSuccess, setRefreshSuccess] = useState('')
  const [writing, setWriting] = useState(false)
  const writePending = useRef(false)
  const searchField = useRef<HTMLInputElement>(null)
  const statusField = useRef<HTMLSelectElement>(null)
  const pagination = useRef<HTMLElement>(null)
  const listPanel = useRef<HTMLDivElement>(null)
  const retryControl = useRef<HTMLButtonElement>(null)
  const dialogRetry = useRef<HTMLButtonElement>(null)
  const retryPending = useRef(false)
  const focusAfterLoad = useRef<LoadFocus | null>(null)

  const [retrying, setRetrying] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const activeRead = useRef<AbortController | null>(null)
  const currentQuery = useRef(query)
  useLayoutEffect(() => { currentQuery.current = query }, [query])
  const pendingAction = useRef<RowAction | null>(null)
  const focusFeedback = useRef(false)
  const feedback = useRef<HTMLDivElement>(null)
  const detailsPanel = useRef<HTMLDivElement>(null)
  const savePending = useRef(false)
  const rows = page ?? (refreshing ? result?.page : undefined)
  const failed = result?.query === query && (!page || detailFailed)
  const checking = !!dialogNotice && (!page || !!detailFailed)
  const refreshError = detailFailed
    ? 'Inventory loaded, but the record could not be refreshed. Its status may be out of date. Try again won’t repeat the save.'
    : 'Could not refresh the certificate inventory. Try again reloads the list.'
  const extraFilters = [
    !serviceError && query.service.trim() && 'Service: ' + query.service,
    !ownerError && query.owner.trim() && 'Owner: ' + query.owner,
    query.source && 'Source: ' + (query.source === 'step_ui' ? 'Step UI' : 'unknown'),
    query.expires_in > 0 && 'Expires within ' + query.expires_in + ' days',
  ].filter(Boolean).join(' · ')

  useLayoutEffect(() => {
    const focus = focusAfterLoad.current
    focusAfterLoad.current = null
    if (!focus || (document.activeElement !== document.body && !document.activeElement?.matches(':disabled'))) return
    if (focus.target === 'heading') firstHeading.current?.focus()

    if (focus.target === 'retry') retryControl.current?.focus()
    if (focus.target === 'search') searchField.current?.focus()
    if (focus.target === 'row') {
      const { revokedId } = focus
      const details = revokedId ? document.getElementById(`inventory-details-${revokedId}`) : null
      const filter = revokedId && query.status ? statusField.current : searchField.current
      const target = details ?? filter
      target?.focus()
    }
  }, [result, query.status])

  const returnTo = useRef<{ id: string, fallback?: string } | null>(null)

  function closeDetails() {
    if (!selectedCert) return
    returnTo.current = { id: `inventory-details-${selectedCert.id}` }
    setFormBase(null)
  }

  useEffect(() => {
    if (selectedCert || !returnTo.current) return
    const heading = firstHeading.current
    // While the row is unmounted, keep a keyboard target. Only follow the
    // returning row if the user hasn't moved away during the refresh.
    if (document.activeElement === document.body || document.activeElement === heading) {
      const { id, fallback } = returnTo.current
      const button = document.getElementById(id)
      const target = button && !button.matches(':disabled') ? button
        : (fallback && document.getElementById(fallback)) || retryControl.current || heading
      target?.focus()
      if (result?.query !== query) return
    }
    returnTo.current = null
  }, [selectedCert, query, result])

  function change(filters: Partial<Query>) {
    activeRead.current?.abort()
    returnTo.current = null
    setEdit(undefined)
    setRefreshing(false)
    setFailure(undefined)
    setRefreshSuccess('')
    setRetrying(false)
    retryPending.current = false
    setQuery(previous => ({ ...previous, offset: 0, ...filters }))
  }

  function changePage(offset: number) {
    // Move focus on activation only. A later response must not interrupt typing.
    firstHeading.current?.focus()
    change({ offset })
  }

  function sortBy(column: SortColumn) {
    change({ column, direction: column === query.column && query.direction === 'ascending' ? 'descending' : 'ascending' })
  }

  function rememberListFocus() {
    // The operator may have moved to another row or page while a write was pending.
    const active = document.activeElement
    if (active?.id.startsWith('inventory-') && active.closest('tbody, nav')) {
      const fallback = active.closest('tr')?.querySelector('[id^="inventory-details-"]')?.id
      returnTo.current = { id: active.id, fallback }
    }
  }

  function loadCertificates() {
    activeRead.current?.abort()
    setQuery(previous => ({ ...previous }))
  }

  function retry(button: HTMLButtonElement) {
    if (retryPending.current) return
    retryPending.current = true
    button.focus()
    setRetrying(true)
    loadCertificates()
  }

  // Feedback can change the height of the dialog several times. Keep the
  // active control and its focus ring visible without moving the page.
  useLayoutEffect(() => {
    const dialog = detailsPanel.current?.closest('dialog')
    if (!dialog) return
    const block = feedback.current
    const showResult = focusFeedback.current || document.activeElement === document.body
    focusFeedback.current = false
    if (block && showResult) block.focus({ preventScroll: true })
    const active = document.activeElement
    if (!active || !dialog.contains(active)) return
    if (active === block) {
      block.scrollIntoView({ block: 'center' })
      return
    }
    const bounds = dialog.getBoundingClientRect()
    const control = active.getBoundingClientRect()
    const margin = 8
    const error = active.getAttribute('aria-describedby') === 'metadata-error'
      ? dialog.querySelector('#metadata-error')?.getBoundingClientRect() : undefined
    const bottom = error && error.bottom - control.top <= bounds.bottom - bounds.top - 2 * margin
      ? Math.max(control.bottom, error.bottom) : control.bottom
    if (bottom > bounds.bottom - margin) dialog.scrollTop += bottom - bounds.bottom + margin
    else if (control.top < bounds.top + margin) dialog.scrollTop -= bounds.top + margin - control.top
  }, [edit, saveError, savingId, formBase, failed, retrying, fieldError])

  useEffect(() => {
    if (filterError) return
    const controller = new AbortController()
    activeRead.current = controller
    const { column, direction, ...filters } = query
    certificateApi.listCertificates({
      ...filters, limit: pageSize, sort: column, order: direction === 'ascending' ? 'asc' : 'desc',
    }, controller.signal).then(async page => {
      if (controller.signal.aborted) return
      const last = Math.max(0, Math.ceil(page.total / pageSize) - 1) * pageSize
      if (query.offset > last) {
        setQuery(current => current === query ? { ...query, offset: last } : current)
        return
      }
      const failedIds = new Set<string>()
      const known = confirmed.current
      const saved = latestEdit.current
      if (saved && !pendingAction.current) {
        const previous = saved.current
        let fresh = page.certificates.find(row => row.id === previous.id)
        if (!fresh) {
          // A filter or page boundary can hide an expiry, revocation or archive.
          const detail = await certificateApi.getCertificate(previous.id, controller.signal).catch(() => null)
          if (controller.signal.aborted) return
          fresh = detail?.certificate
        }
        // An older response cannot confirm the version for another write.
        if (fresh?.id !== previous.id || fresh.version === undefined || fresh.version < (previous.version ?? 0)) {
          failedIds.add(previous.id)
        } else {
          known.set(fresh.id, description(fresh))
          const current = fresh.version === previous.version
            ? { ...fresh, unmatched_filters: previous.unmatched_filters } : fresh
          setEdit(open => open === saved ? { ...saved, current } : open)
        }
      }
      // Older servers omit expiry_ms. Freeze the fallback at receipt as well.
      const received = Date.now()
      const certificates = page.certificates.map(cert => {
        const last = known.get(cert.id)
        if (last && last.version !== undefined) {
          if (cert.version === undefined || cert.version < last.version) {
            failedIds.add(cert.id)
            cert = { ...cert, ...last }
          } else {
            known.set(cert.id, description(cert))
          }
        }
        if (cert.expiry_ms !== undefined) return cert
        const delta = Date.parse(cert.not_after) - received
        const expiry_ms = cert.status === 'active' ? Math.max(1, delta)
          : cert.status === 'expired' ? Math.min(0, delta) : delta
        return { ...cert, expiry_ms }
      })
      const action = pendingAction.current
      if (action) {
        if (pagination.current?.contains(document.activeElement)) {
          focusAfterLoad.current = { target: 'heading' }
        } else if (listPanel.current?.contains(document.activeElement)) {
          focusAfterLoad.current = { target: 'row', revokedId: action.revokedId }
        }
        setFormBase(open => open && (certificates.find(row => row.id === open.id) ?? null))
      }
      if ((!saved || !failedIds.has(saved.current.id)) && retryPending.current) {
        if (document.activeElement === retryControl.current) focusAfterLoad.current = { target: 'search' }
        if (document.activeElement === dialogRetry.current) feedback.current?.focus()
      }
      setResult({ query, page: { ...page, certificates }, failedIds })
      setRefreshSuccess('')
      finish()
    }).catch(() => {
      if (controller.signal.aborted) return
      const action = pendingAction.current
      if (action) {
        setRefreshSuccess(action.success)
        if (pagination.current?.contains(document.activeElement) || listPanel.current?.contains(document.activeElement) || detailsPanel.current?.closest('dialog')?.contains(document.activeElement)) {
          focusAfterLoad.current = { target: 'retry' }
        }
        setFormBase(null)
      }
      setResult({ query })
      finish()
    })

    function finish() {
      if (pendingAction.current) {
        pendingAction.current = null
        writePending.current = false
        setWriting(false)
        setRefreshing(false)
      }
      retryPending.current = false
      setRetrying(false)
    }
    return () => controller.abort()
  }, [query, filterError])

  // Keep the input nodes (and keyboard focus) across version changes. Only
  // replace their values on a confirmed PUT or explicit discard, never on GET.
  function loadForm(form: HTMLFormElement, cert: Certificate) {
    for (const name of ['inventory_owner', 'service'] as const) {
      const field = form.elements.namedItem(name) as HTMLInputElement
      field.value = cert[name] ?? ''
    }
    setFieldError(undefined)
    setFormBase(cert)
  }

  async function saveMetadata(cert: Certificate, form: HTMLFormElement) {
    if (!canEdit || !editorId || blockedEditor || filterError || checking || newer || writePending.current || savePending.current || cert.archived_at || cert.version === undefined) return
    const invalid = metadataError(form)
    setFieldError(invalid)
    if (invalid) {
      (form.elements.namedItem(invalid.name) as HTMLInputElement).focus()
      return
    }
    const origin = document.activeElement
    setFormBase(cert)
    savePending.current = true
    setEdit(undefined)
    setSavingId(cert.id)
    function verifySave(message: string) {
      rememberListFocus()
      setEdit(open => open && open.current.id !== cert.id ? open
        : { current: cert, filters: query, conflict: false, uncertain: true, message: message + ' Record ID ' + cert.id + '.' })
      loadCertificates()
    }
    setFailure(undefined)
    let conflict = false
    let current: Certificate
    let message = 'Inventory details saved.'
    try {
      current = await certificateApi.updateMetadata(cert.id, {
        expected_admin_id: editorId,
        inventory_owner: (form.elements.namedItem('inventory_owner') as HTMLInputElement).value,
        service: (form.elements.namedItem('service') as HTMLInputElement).value,
        version: cert.version,
        filter_owner: query.owner || undefined,
        filter_service: query.service || undefined,
      })
    } catch (error: any) {
      if (error.response?.status !== 409 || !error.response.data?.certificate) {
        const status = error.response?.status
        const reason = error.response?.data?.error || 'Could not confirm the save.'
        if (status === 412) rejectInventoryAccount(admin)
        else if (!status || status >= 500 || status === 408 || status === 409) verifySave(reason)
        else setFailure({ id: cert.id, message: reason })
        return
      }
      conflict = true
      current = error.response.data.certificate
      message = current.archived_at ? 'Your changes were not saved because this certificate was archived.'
        : 'Another administrator changed this record. Your changes were not saved. Review the current values.'
    } finally {
      focusFeedback.current = form.isConnected && origin === document.activeElement
      savePending.current = false
      setSavingId(undefined)
    }
    if (current?.id !== cert.id || current.version === undefined ||
        (conflict ? current.version < cert.version : current.version !== cert.version + 1)) {
      verifySave('Could not verify the returned record.')
      return
    }
    confirmed.current.set(current.id, description(current))
    message += ' Record ID ' + cert.id + '.'
    rememberListFocus()
    // Archiving does not advance the description version. Keep the draft and
    // its original version until a read confirms whether editing can resume.
    const archiveConflict = conflict && !!current.archived_at
    if (form.isConnected && !archiveConflict) loadForm(form, current)
    setEdit(open => open && open.current.id !== cert.id ? open : { conflict, archiveConflict, current, message, filters: query })
    loadCertificates()
  }

  const saveRow = async ({ action, confirmation, request, successMessage, fallbackError }: {
    action: RowAction
    confirmation: string
    request: () => Promise<unknown>
    successMessage: string
    fallbackError: string
  }) => {
    if (!canEdit || savePending.current || writePending.current || writing || !confirm(confirmation)) return
    setEdit(undefined)
    setFailure(undefined)
    writePending.current = true
    setWriting(true)
    try {
      await request()
      toast.success(successMessage)
      pendingAction.current = action
      // Keep the focused row mounted only if the POST still belongs to this view.
      if (currentQuery.current !== query) rememberListFocus()
      setRefreshing(currentQuery.current === query)
      loadCertificates()
    } catch (error: any) {
      if (action.revokedId) setRevocationNotice(error.response?.data?.error || fallbackError)
      toast.error(error.response?.data?.error || fallbackError)
      writePending.current = false
      setWriting(false)
    }
  }

  const handleRevoke = (cert: Certificate) => {
    if (!cert.serial) return
    const marker = admin?.operation_session
    if (!marker) {
      setRevocationNotice('Cannot verify your session. Reload Inventory before revoking.')
      return
    }
    return saveRow({
      action: { revokedId: cert.id, success: 'Certificate revoked.' },
      confirmation: `Revoke ${cert.cn} in Step CA?\nSerial number\n${formatCertificateSerial(cert)}\nRecord ID: ${cert.id}\n\n` +
        'If Step CA accepts the request, it marks this serial as revoked and blocks renewal. Clients may still accept the certificate depending on whether and when they check for revocation.',
      request: () => certificateApi.revokeCertificate(cert.id, marker),
      successMessage: (cert.key_delivery === 'failed'
        ? 'Certificate revoked. Open Issue Certificate if you still need a certificate.'
        : 'Certificate revoked successfully!') + ' Record ID: ' + cert.id,
      fallbackError: 'Revocation uncertain. Check Inventory → Operations. Do not retry.',
    })
  }

  // 2026-10-24: Manually archive revoked or expired certificates.
  const handleArchive = (cert: Certificate) => {
    return saveRow({
      action: { success: 'Certificate archived.' },
      confirmation: `Archive certificate for ${cert.cn}?\nSerial number\n${formatCertificateSerial(cert) || 'Unavailable'}\nRecord ID: ${cert.id}\n\n` +
        'This hides the record from Inventory and excludes it from expiry reminders. ' +
        'It does not revoke the certificate. You can restore the record from Archive.',
      request: () => certificateApi.archiveCertificate(cert.id),
      successMessage: 'Certificate archived successfully! Record ID: ' + cert.id,
      fallbackError: 'Failed to archive certificate',
    })
  }

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'active':
        return <CheckCircle className="h-4 w-4 text-success" />
      case 'revoked':
        return <X className="h-4 w-4 text-danger" />
      case 'expired':
        return <Clock className="h-4 w-4 text-subtle" />
      default:
        return <Clock className="h-4 w-4 text-subtle" />
    }
  }

  const getExpiryColor = (status: ReturnType<typeof getExpiryStatus>) => {
    switch (status) {
      case 'critical':
        return 'text-danger bg-danger-soft'
      case 'warning':
        return 'text-warning bg-warning-soft'
      case 'expired':
        return 'text-danger bg-danger-soft'
      default:
        return 'text-success bg-success-soft'
    }
  }

  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-7xl">
        <header className="page-heading">
          <PageTitle>Certificate inventory</PageTitle>
          {canEdit && <Link className="record-action border border-control text-brand" href="/inventory/operations">Operations</Link>}
          <span className="record-count min-h-5 min-w-48 sm:text-right" role="status">
            {page && <>{page.total > 0 && `${query.offset + 1}–${query.offset + page.certificates.length} of `}{page.total} {page.total === 1 ? 'certificate' : 'certificates'}</>}
          </span>
        </header>
        <p className="mb-3 text-sm text-subtle">
          Certificates recorded by this Step UI instance. Certificates issued elsewhere, including via ACME, may be missing.
        </p>
        {canEdit && revocationNotice && <p role="alert" className="mb-3 text-danger [overflow-wrap:anywhere]">{revocationNotice} <Link href="/inventory/operations" className="underline">Check Operations</Link></p>}
        <p role="status" className="sr-only">{writing ? 'Updating the certificate inventory…' : ''}</p>
        <div className="panel">
          <div className="list-toolbar inventory-filters" role="search" aria-label="Filter inventory">
            <label className="search-field">
              <Search size={16} aria-hidden="true" />
              <span className="sr-only">Search certificates by common name, SAN or serial</span>
              <input ref={searchField} aria-invalid={!!searchError} aria-describedby={searchError ? 'filter-error search-rule' : 'search-rule'} id="search" type="search" value={query.q} onChange={event => change({ q: event.target.value })}
                placeholder="CN, SAN or serial" />
            </label>
            <select ref={statusField} id="status" aria-label="Certificate status" value={query.status} onChange={event => change({ status: event.target.value })}>
              <option value="">All statuses</option>
              <option value="active">Active</option>
              <option value="revoked">Revoked</option>
              <option value="expired">Expired</option>
              <option value="unverified">Unverified revocation</option>
            </select>
            <button type="button" className="clear-filters" disabled={!filtered}
              onClick={() => { change(emptyFilters); searchField.current?.focus() }}>Clear filters</button>
            <p id="search-rule" className="w-full text-xs text-subtle">
              Full serials (decimal or 0x hex) take priority before filters. Otherwise search matches part of a name or displayed serial.
            </p>
            <details className="w-full min-w-0">
              <summary className="cursor-pointer py-2 font-medium text-brand [overflow-wrap:anywhere]">Filters{extraFilters && <span className="font-normal text-body"> · {extraFilters}</span>}</summary>
              <div className="grid grid-cols-1 gap-3 py-2 sm:grid-cols-2 lg:grid-cols-4">
                <label>Service<input className="mt-1 block w-full px-3 py-2" aria-invalid={!!serviceError} aria-describedby={serviceError ? 'filter-error' : undefined} value={query.service} onChange={e => change({ service: e.target.value })} /></label>
                <label>Owner<input className="mt-1 block w-full px-3 py-2" aria-invalid={!!ownerError} aria-describedby={ownerError ? 'filter-error' : undefined} value={query.owner} onChange={e => change({ owner: e.target.value })} /></label>
                <label>Source<select className="mt-1 block w-full px-3 py-2" value={query.source} onChange={e => change({ source: e.target.value })}>
                  <option value="">All sources</option><option value="step_ui">Step UI</option><option value="unknown">Source unknown</option>
                </select></label>
                <label>Expires<select className="mt-1 block w-full px-3 py-2" value={query.expires_in} onChange={e => change({ expires_in: Number(e.target.value) })}>
                  <option value={0}>Any time</option>
                  {[7, 30, 90].map(days => <option key={days} value={days}>Within {days} days</option>)}
                </select></label>
              </div>
            </details>
            {filterError && <p id="filter-error" role="alert" className="w-full text-sm text-danger">{filterError}</p>}
          </div>
          {staleAccount && !selectedCert && <p ref={accountWarning} tabIndex={-1} role="alert" className="p-3 text-sm text-danger">{readOnlyWarning}</p>}
          {failure && !selectedCert && <p role="alert" className="p-3 text-sm [overflow-wrap:anywhere]">Record ID: {failure.id} · {failure.message}</p>}
          {notice && !selectedCert && <p className={`p-3 text-sm [overflow-wrap:anywhere] ${edit?.uncertain ? 'bg-danger-soft text-danger' : edit?.conflict ? 'bg-warning-soft text-warning' : 'bg-success-soft text-success'}`} role="status">{notice}</p>}
          <div className="overflow-x-auto" ref={listPanel}>
            <table aria-busy={!filterError && result?.query !== query} aria-label="Certificate inventory" role="table" className="record-table inventory-table min-w-full divide-y divide-line">
              <thead className="bg-canvas">
                <tr>
                  {columns.map(({ key, label }) => {
                    const direction = query.column === key ? query.direction : undefined
                    const Icon = direction === undefined ? ArrowUpDown : direction === 'ascending' ? ArrowUp : ArrowDown
                    return <th key={key} scope="col" aria-sort={direction} className="inventory-sort">
                      <button ref={key === columns[0].key ? firstHeading : undefined} type="button" onClick={() => sortBy(key)}>{label}<Icon size={14} aria-hidden="true" /></button>
                    </th>
                  })}
                  <th scope="col" className="actions-heading px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                    Actions
                  </th>
                </tr>
              </thead>
              {rows && <tbody className="bg-surface divide-y divide-line">
                {rows.certificates.length === 0 && <tr><td colSpan={6}>
                  <div className="empty-state"><Search size={24} /><strong>{filtered ? 'No matching records in Inventory' : 'No records in Inventory'}</strong>
                    <p>{filtered ? 'Clear the filters or check Step CA for other certificates.' : 'Check Archive or Step CA for other certificates.'}</p>
                  </div>
                </td></tr>}
                {rows.certificates.map(cert => {
                  const expiry = getExpiryStatus(cert.not_after, cert.expiry_ms)
                  const identity = `${cert.cn}, ${cert.serial ? `serial ${formatCertificateSerial(cert)}` : 'serial unavailable'}, ID ${cert.id}`
                  return (
                    <tr key={cert.id} className="hover:bg-canvas">
                      <td data-label="Certificate" className="px-4 py-2.5 text-sm font-medium text-ink">
                        {cert.cn}
                        <div className="text-xs font-normal text-subtle">{sourceLabel(cert)} · ID {cert.id}</div>
                        <div className="mt-1 text-xs font-normal text-subtle">
                          <span className={cert.serial ? 'sr-only' : 'block'}>Serial number </span>
                          <code className="select-text">{formatCertificateSerial(cert) || 'Unavailable'}</code>
                        </div>
                      </td>
                      <td data-label="Status" className="px-4 py-2.5">
                        <div className="flex items-center">
                          {getStatusIcon(cert.status)}
                          <span className="ml-2 text-sm text-ink first-letter:uppercase">{recordedStatus(cert)}</span>
                        </div>
                        {cert.key_delivery === 'failed' && <p className="mt-1 text-xs font-semibold text-danger">Key delivery failed</p>}
                        <p className="mt-1 max-w-48 text-xs text-subtle empty:hidden">{revocationAdvice(cert, isAdmin)}</p>
                      </td>
                      <td data-label="Expires" className="px-4 py-2.5 text-sm text-ink">
                        <InventoryDate value={cert.not_after} />
                      </td>
                      <td data-label="Days left" className="px-4 py-2.5">
                        <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${getExpiryColor(expiry)}`}>
                          {formatDaysLeft(cert.not_after, cert.expiry_ms)}
                        </span>
                      </td>
                      <td data-label="Created" className="px-4 py-2.5 text-sm text-subtle">
                        <InventoryDate value={cert.created_at} />
                      </td>
                      <td data-label="Actions" className="px-4 py-2.5 text-sm font-medium">
                        <div className="inventory-actions">
                          {canEdit && !cert.serial_conflict && cert.status === 'active' && (
                            <Link id={`inventory-renew-${cert.id}`} href={cert.key_strategy === 'server' ? `/issue?renew=${encodeURIComponent(cert.id)}` : '/sign-csr'}
                              className="record-action text-brand">
                              {cert.key_strategy === 'server'
                                ? cert.key_delivery === 'failed' ? 'Review recovery options' : 'Reissue with a new key'
                                : 'Sign a fresh CSR'}
                              <span className="sr-only"> for {identity}</span>
                            </Link>
                          )}
                          <div className="flex flex-wrap gap-2">
                            <button
                              id={`inventory-details-${cert.id}`}
                              type="button"
                              aria-disabled={writing}
                              onClick={() => {
                                if (writePending.current || writing) return
                                setFailure(undefined)
                                setEdit(result?.failedIds?.has(cert.id)
                                  ? { current: cert, filters: query, conflict: true, message: 'Showing the last confirmed description. Record ID ' + cert.id + '.' }
                                  : undefined)
                                setFieldError(undefined)
                                setEditorId(isAdmin ? admin.id : undefined)
                                setFormBase(cert)
                              }}
                              className="record-action text-body aria-disabled:cursor-wait aria-disabled:opacity-70"
                              aria-label={`Details for ${identity}`}
                            >
                              Details
                            </button>
                            {canEdit && !cert.serial_conflict && cert.status === 'active' && cert.serial && (
                              <button
                                type="button"
                                aria-disabled={writing || !!savingId}
                                id={`inventory-revoke-${cert.id}`}
                                onClick={() => handleRevoke(cert)}
                                className="record-action text-danger aria-disabled:cursor-wait aria-disabled:opacity-70"
                                aria-label={`Revoke certificate for ${identity}`}
                              >
                                Revoke
                              </button>
                            )}
                            {canEdit && (cert.status === 'revoked' ||
                              expiry === 'expired') && (
                              <button
                                type="button"
                                aria-disabled={writing || !!savingId}
                                id={`inventory-archive-${cert.id}`}
                                onClick={() => handleArchive(cert)}
                                className="record-action text-warning aria-disabled:cursor-wait aria-disabled:opacity-70"
                                aria-label={`Archive certificate for ${identity}`}
                              >
                                Archive
                              </button>
                            )}
                          </div>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>}
            </table>
          </div>
          {!filterError && !rows && !failed && !retrying && <div className="loading-area min-h-0 py-3"><p role="status">Loading…</p></div>}
          {(failed || retrying) && <div className="error-panel m-2 flex flex-wrap items-center justify-between gap-3">
            <p role={retrying ? 'status' : 'alert'}>
              {refreshSuccess && `${refreshSuccess} `}
              {retrying ? (refreshSuccess ? 'Reloading the list…' : 'Loading…') : (refreshSuccess || edit)
                ? refreshError : 'Could not load the certificate inventory.'}
            </p>
            <button ref={retryControl} type="button" aria-disabled={retrying}
              className="record-action border border-control bg-surface px-3 text-body aria-disabled:cursor-wait aria-disabled:opacity-70"
              onClick={event => retry(event.currentTarget)}>Try again</button>
          </div>}
          {rows && <nav ref={pagination} aria-label="Inventory pages" className="list-toolbar justify-between">
            <button id="inventory-previous" className="clear-filters" disabled={!query.offset} onClick={() => changePage(query.offset - pageSize)}>Previous</button>
            <span>Page {query.offset / pageSize + 1} of {Math.max(1, Math.ceil(rows.total / pageSize))}</span>
            <button id="inventory-next" className="clear-filters" disabled={!rows.has_more} onClick={() => changePage(query.offset + pageSize)}>Next</button>
          </nav>}
        </div>

        {/* Certificate Details Modal */}
        {selectedCert && (
          <Modal titleId="certificate-title" onClose={closeDetails}>
            <div ref={detailsPanel} className="mt-3 [overflow-wrap:anywhere]">
              <div className="flex items-center justify-between mb-4">
                <h2 id="certificate-title" className="text-base font-semibold text-ink">Certificate Details</h2>
                <button aria-label="Close dialog"
                  onClick={closeDetails}
                  className="record-action text-subtle hover:text-body"
                >
                  <X className="h-6 w-6" aria-hidden="true" />
                </button>
              </div>
              <div className="space-y-3">
                <div>
                  <p className="text-sm font-medium text-subtle">Common Name</p>
                  <p className="text-sm text-ink">{selectedCert.cn}</p>
                  <p className="text-xs text-subtle">Record ID: {selectedCert.id}</p>
                </div>
                <div>
                  <p className="text-sm font-medium text-subtle">Serial number</p>
                  <div className="flex flex-wrap items-center gap-x-2">
                    {serial ? <SerialCopy key={selectedCert.id} serial={serial} /> : <code>Unavailable</code>}
                  </div>
                </div>
                {selectedCert.sans && selectedCert.sans.length > 0 && (
                  <div>
                    <p className="text-sm font-medium text-subtle">Subject Alternative Names</p>
                    <ul className="text-sm text-ink">
                      {selectedCert.sans.map((san, index) => (
                        <li key={index}>• {san}</li>
                      ))}
                    </ul>
                  </div>
                )}
                <div>
                  <p className="text-sm font-medium text-subtle">Status</p>
                  <p className="text-sm text-ink first-letter:uppercase">{recordedStatus(selectedCert)}</p>
                </div>
                {selectedCert.key_delivery === 'failed' && <div className="text-sm">
                  <p className="font-semibold text-danger">Key delivery failed</p>
                  <p className="text-body">Step UI cannot recover the private key. {revocationAdvice(selectedCert, isAdmin)}</p>
                </div>}
                <div>
                  <p className="text-sm font-medium text-subtle">Expires</p>
                  <p className="text-sm text-ink">{formatDate(selectedCert.not_after)}</p>
                </div>
                <div>
                  <p className="text-sm font-medium text-subtle">Recorded by</p>
                  <p className="text-sm text-ink">{selectedCert.owner || 'Unknown'}</p>
                </div>
                <div className="text-sm">
                  <p>{selectedCert.source === 'step_ui' ? 'Source · Step UI' : 'Source unknown'}</p>
                  {isAdmin && !selectedCert.serial && selectedCert.key_delivery !== 'failed' && <p>{revocationAdvice(selectedCert, isAdmin)}</p>}
                  {selectedCert.last_observed_at && <p>Last observed · {formatDate(selectedCert.last_observed_at)}</p>}
                  {!isAdmin && <p>Only administrators can edit details, reissue, revoke or archive certificates.</p>}
                  {selectedCert.status !== 'active' && <p>Reissue and revocation require an active certificate.</p>}
                  {selectedCert.status === 'active' && !selectedCert.archived_at && <p>Archive is available after expiry or revocation.</p>}
                  {!selectedCert.has_retained_certificate && <p>Certificate download unavailable. No public certificate retained.</p>}
                  {!selectedCert.has_retained_chain && <p>Chain download unavailable. No chain retained.</p>}
                </div>
                {canEdit && editorId && !blockedEditor && formBase && formBase.version !== undefined ?
                  <form key={formBase.id} className="space-y-2 rounded-lg border border-line bg-canvas p-3 text-sm" aria-label="Edit inventory details"
                    onInput={event => setFieldError(metadataError(event.currentTarget))}
                    onSubmit={event => {
                      event.preventDefault()
                      saveMetadata(selectedCert, event.currentTarget)
                    }}>
                    <h3 className="font-semibold text-ink">Edit details</h3>
                    <p className="text-subtle">{selectedCert.archived_at
                      ? 'These fields are read-only. Close discards edits.'
                      : 'Both fields are optional. Save a blank field to clear it. Later edits are unsaved until you select Save details again. Close discards edits.'}</p>
                    <label className="block font-medium">Owner<input className="mt-1 block w-full px-3 py-2 font-normal" name="inventory_owner"
                      aria-invalid={fieldError?.name === 'inventory_owner'} aria-describedby={fieldError?.name === 'inventory_owner' ? 'metadata-error' : undefined} readOnly={saving || !!selectedCert.archived_at}
                      placeholder="Owner not assigned" defaultValue={formBase.inventory_owner} /></label>
                    <label className="block font-medium">Service<input className="mt-1 block w-full px-3 py-2 font-normal" name="service"
                      aria-invalid={fieldError?.name === 'service'} aria-describedby={fieldError?.name === 'service' ? 'metadata-error' : undefined} readOnly={saving || !!selectedCert.archived_at}
                      defaultValue={formBase.service} /></label>
                    {fieldError && <p id="metadata-error" role="alert" className="text-danger">{fieldError.message}</p>}
                    {newer && <div role="alert" className="rounded-md bg-warning-soft p-2 text-warning">
                      <p>A newer description is on the server. Your draft still uses the previous version.</p>
                      <p>Owner · {selectedCert.inventory_owner || 'Not assigned'}</p>
                      <p>Service · {selectedCert.service || 'Not assigned'}</p>
                      {!selectedCert.archived_at && <button type="button" className="clear-filters" onClick={event => {
                        loadForm(event.currentTarget.form!, selectedCert)
                        feedback.current?.focus()
                      }}>Discard draft and load latest values</button>}
                    </div>}
                    {checking && !selectedCert.archived_at && <p id="save-check" className="text-subtle">
                      {failed ? 'Refresh before saving further changes.' : 'Checking the latest record. You can keep editing while you wait.'}
                    </p>}
                    {!(edit?.archiveConflict && selectedCert.archived_at) && <button aria-describedby={checking ? 'save-check' : undefined} className="min-h-11 rounded-md bg-action px-4 font-medium text-white hover:bg-action-hover aria-disabled:opacity-70" aria-disabled={!!savingId || writing || checking || newer || !!selectedCert.archived_at} type="submit">{saving ? 'Saving…' : savingId ? 'Waiting for previous save…' : 'Save details'}</button>}
                  </form> : <div className="text-sm">
                    <p>{selectedCert.inventory_owner ? 'Owner · ' + selectedCert.inventory_owner : 'Owner not assigned'}</p>
                    <p>Service · {selectedCert.service || 'Not assigned'}</p>
                  </div>}
                {(saveError || dialogNotice) && (
                  <div ref={feedback} tabIndex={-1} aria-atomic="true"
                    role={saveError || edit?.uncertain || failed ? 'alert' : 'status'}
                    className={`rounded-lg border p-3 text-sm font-medium ${saveError || edit?.uncertain ? 'border-danger text-danger bg-danger-soft'
                      : edit?.conflict ? 'border-warning text-warning bg-warning-soft' : 'border-success text-success bg-success-soft'}`}>
                    <p>{saveError || dialogNotice}</p>
                    {edit?.uncertain && !checking && <p>Drafts are kept until you discard them or close this dialog. Check the server record before retrying.</p>}
                    {dialogNotice && (failed || retrying) && (
                      <div className="mt-2 border-t border-current pt-2 text-danger">
                        <p id="refresh-error">{retrying ? 'Refreshing Inventory…' : detailFailed ? refreshError : 'Could not refresh Inventory. Try again refreshes Inventory without saving again.'}</p>
                        <button ref={dialogRetry} className="record-action mt-2 border border-control bg-surface font-semibold text-brand"
                          aria-describedby="refresh-error" aria-disabled={retrying} onClick={event => retry(event.currentTarget)}>Try again</button>
                      </div>
                    )}
                  </div>
                )}
                <div>
                  <p className="text-sm font-medium text-subtle">Key Strategy</p>
                  <p className="text-sm text-ink">{selectedCert.key_strategy}</p>
                </div>
                <div>
                  <p className="text-sm font-medium text-subtle">Created</p>
                  <p className="text-sm text-ink">{formatDate(selectedCert.created_at)}</p>
                </div>
              </div>
              {(selectedCert.has_retained_certificate || selectedCert.has_retained_chain) && (
                <div className="mt-4 flex flex-wrap gap-2">
                  {selectedCert.has_retained_certificate && (
                    <button type="button" onClick={() => certificateApi.downloadRetainedCertificate(selectedCert.id).catch(() => toast.error('Certificate download failed'))}
                      className="px-3 py-2 text-sm text-brand border border-line rounded hover:bg-tint">
                      Download certificate
                    </button>
                  )}
                  {selectedCert.has_retained_chain && (
                    <button type="button" onClick={() => certificateApi.downloadRetainedChain(selectedCert.id).catch(() => toast.error('Chain download failed'))}
                      className="px-3 py-2 text-sm text-brand border border-line rounded hover:bg-tint">
                      Download chain
                    </button>
                  )}
                </div>
              )}
              <div className="mt-6 flex justify-end space-x-3">
                <button
                  onClick={closeDetails}
                  className="record-action border border-control px-4 text-body"
                >
                  Close
                </button>
              </div>
            </div>
          </Modal>
        )}
      </div>
    </div>
  )
}
