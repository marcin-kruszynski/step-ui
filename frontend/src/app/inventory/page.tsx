'use client'

import { PageTitle } from '@/app/navigation'

import { copyToClipboard } from '@/lib/copy-to-clipboard'
import Modal from '@/components/Modal'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.

import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { certificateApi, Certificate } from '@/lib/api'
import { formatDate, formatDaysLeft, getExpiryStatus } from '@/lib/utils'
import { CheckCircle, Clock, Search, ArrowDown, ArrowUp, ArrowUpDown, X } from 'lucide-react'
import { toast } from 'react-hot-toast'
import Link from 'next/link'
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
type LoadState = 'loading' | 'ready' | 'error' | 'retrying'
type RowAction = { success: string; revokedId?: string }
type LoadFocus = { target: 'row'; revokedId?: string } | { target: 'retry' | 'search' }
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })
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

function compareCertificates(a: Certificate, b: Certificate, column: SortColumn) {
  if (column === 'cn' || column === 'status') return collator.compare(a[column], b[column])
  const field = column === 'days_left' ? 'not_after' : column
  return Date.parse(a[field]) - Date.parse(b[field])
}

function revocationAdvice(cert: Certificate, canEdit: boolean) {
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
  const canEdit = admin?.role === 'admin'
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [loadState, setLoadState] = useState<LoadState>('loading')
  const [refreshSuccess, setRefreshSuccess] = useState('')
  const [searchTerm, setSearchTerm] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [selectedCertId, setSelectedCertId] = useState<string | null>(null)
  const [writing, setWriting] = useState(false)
  const writePending = useRef(false)
  const selectedCert = certificates.find(cert => cert.id === selectedCertId)
  const detailsOpener = useRef<HTMLButtonElement>(null)
  const searchField = useRef<HTMLInputElement>(null)
  const statusField = useRef<HTMLSelectElement>(null)
  const listPanel = useRef<HTMLDivElement>(null)
  const retryControl = useRef<HTMLButtonElement>(null)
  const retryPending = useRef(false)
  const focusAfterLoad = useRef<LoadFocus | null>(null)

  useLayoutEffect(() => {
    const focus = focusAfterLoad.current
    focusAfterLoad.current = null
    if (!focus || document.activeElement !== document.body) return

    if (focus.target === 'retry') retryControl.current?.focus()
    if (focus.target === 'search') searchField.current?.focus()
    if (focus.target === 'row') {
      const { revokedId } = focus
      const details = revokedId ? document.getElementById(`inventory-details-${revokedId}`) : null
      const filter = revokedId && statusFilter ? statusField.current : searchField.current
      const target = details ?? filter
      target?.focus()
    }
  }, [certificates, loadState, statusFilter])

  useEffect(() => {
    if (selectedCert || !detailsOpener.current) return
    const opener = detailsOpener.current
    detailsOpener.current = null
    if (opener.isConnected) opener.focus()
    else {
      const target = retryControl.current ?? searchField.current
      target?.focus()
    }
  }, [selectedCert])

  const [sort, setSort] = useState<{ column: SortColumn; direction: SortDirection }>({ column: 'created_at', direction: 'descending' })

  function sortBy(column: SortColumn) {
    setSort(previous => ({
      column,
      direction: previous.column === column && previous.direction === 'ascending' ? 'descending' : 'ascending',
    }))
  }

  const loadCertificates = async ({ retryButton, action }: { retryButton?: HTMLButtonElement; action?: RowAction } = {}) => {
    if (retryButton) {
      if (retryPending.current) return
      retryPending.current = true
      retryButton.focus()
      setLoadState('retrying')
    }

    try {
      const response = await certificateApi.listCertificates({ limit: 0 })
      const active = document.activeElement
      if (action && listPanel.current?.contains(active)) {
        focusAfterLoad.current = { target: 'row', revokedId: action.revokedId }
      }
      if (retryButton && active === retryButton) focusAfterLoad.current = { target: 'search' }
      const next: Certificate[] = response.certificates || []
      setCertificates(next)
      setSelectedCertId(id => id && next.some(cert => cert.id === id) ? id : null)
      setRefreshSuccess('')
      setLoadState('ready')
    } catch (error) {
      if (action) {
        setRefreshSuccess(action.success)
        if (listPanel.current?.contains(document.activeElement)) focusAfterLoad.current = { target: 'retry' }
      }
      setSelectedCertId(null)
      setLoadState('error')
      console.error('Failed to load certificates:', error)
    } finally {
      if (retryButton) retryPending.current = false
    }
  }

  useEffect(() => {
    loadCertificates()
  }, [])

  const saveRow = async ({ action, confirmation, request, successMessage, fallbackError }: {
    action: RowAction
    confirmation: string
    request: () => Promise<unknown>
    successMessage: string
    fallbackError: string
  }) => {
    if (writePending.current || writing || !confirm(confirmation)) return
    writePending.current = true
    setWriting(true)
    try {
      await request()
      toast.success(successMessage)
      await loadCertificates({ action })
    } catch (error: any) {
      console.error(fallbackError, error)
      toast.error(error.response?.data?.error || fallbackError)
    } finally {
      writePending.current = false
      setWriting(false)
    }
  }

  const handleRevoke = (cert: Certificate) => {
    if (!cert.serial) return
    return saveRow({
      action: { revokedId: cert.id, success: 'Certificate revoked.' },
      confirmation: `Revoke ${cert.cn} in Step CA?\nSerial number\n${cert.serial}\n\n` +
        'If Step CA accepts the request, it marks this serial as revoked and blocks renewal. Clients may still accept the certificate depending on whether and when they check for revocation.',
      request: () => certificateApi.revokeCertificate(cert.id),
      successMessage: cert.key_delivery === 'failed'
        ? 'Certificate revoked. Open Issue Certificate if you still need a certificate.'
        : 'Certificate revoked successfully!',
      fallbackError: 'Failed to revoke certificate',
    })
  }


  // 2026-10-24: Manually archive revoked or expired certificates.
  const handleArchive = (cert: Certificate) => {
    return saveRow({
      action: { success: 'Certificate archived.' },
      confirmation: `Archive certificate for ${cert.cn}?\nSerial number\n${cert.serial || 'Unavailable'}\n\n` +
        'This hides the record from Inventory and excludes it from expiry reminders. ' +
        'It does not revoke the certificate. You can restore the record from Archive.',
      request: () => certificateApi.archiveCertificate(cert.id),
      successMessage: 'Certificate archived successfully!',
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

  const getExpiryColor = (notAfter: string) => {
    const status = getExpiryStatus(notAfter)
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

  const filteredCertificates = certificates.filter((cert: Certificate) => {
    const matchesSearch = cert.cn.toLowerCase().includes(searchTerm.toLowerCase()) ||
      cert.serial?.toLowerCase().includes(searchTerm.toLowerCase()) ||
      cert.sans?.some((san: string) => san.toLowerCase().includes(searchTerm.toLowerCase()))
    const matchesStatus = !statusFilter || cert.status === statusFilter
    return matchesSearch && matchesStatus
  }).sort((a, b) => compareCertificates(a, b, sort.column) * (sort.direction === 'ascending' ? 1 : -1))

  const retrying = loadState === 'retrying'

  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-7xl">
        <header className="page-heading">
          <PageTitle>Certificate inventory</PageTitle>
          <span className="record-count" role="status">
            {loadState === 'ready'
              ? <>{searchTerm || statusFilter ? `${filteredCertificates.length} of ${certificates.length}` : certificates.length} {certificates.length === 1 ? 'certificate' : 'certificates'}</>
              : <span aria-hidden="true" className="invisible">0 certificates</span>}
          </span>
        </header>
        <p className="mb-3 text-sm text-subtle">
          Certificates recorded by this Step UI instance. Certificates issued elsewhere, including via ACME, may be missing.
        </p>
        <p role="status" className="sr-only">{writing ? 'Updating the certificate inventory…' : ''}</p>
        {loadState === 'loading' ? (
          <div className="panel loading-area"><p role="status">Loading…</p></div>
        ) : loadState !== 'ready' ? (
          <div className="error-panel mt-0 flex flex-wrap items-center justify-between gap-3">
            <p role={retrying ? 'status' : 'alert'}>
              {refreshSuccess && `${refreshSuccess} `}
              {retrying ? (refreshSuccess ? 'Reloading the list…' : 'Loading…') : refreshSuccess
                ? 'Could not refresh the certificate inventory. Try again reloads the list.'
                : 'Could not load the certificate inventory.'}
            </p>
            <button ref={retryControl} type="button" aria-disabled={retrying}
              className="record-action border border-control bg-surface px-3 text-body aria-disabled:cursor-wait aria-disabled:opacity-70"
              onClick={event => loadCertificates({ retryButton: event.currentTarget })}>Try again</button>
          </div>
        ) : <div ref={listPanel} className="panel">
          <div className="list-toolbar inventory-filters" role="search" aria-label="Filter inventory">
            <label className="search-field">
              <Search size={16} aria-hidden="true" />
              <span className="sr-only">Search certificates by common name, SAN or serial</span>
              <input ref={searchField} id="search" type="search" value={searchTerm} onChange={event => setSearchTerm(event.target.value)}
                placeholder="CN, SAN or serial" />
            </label>
            <select ref={statusField} id="status" aria-label="Certificate status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
              <option value="">All statuses</option>
              <option value="active">Active</option>
              <option value="revoked">Revoked</option>
              <option value="expired">Expired</option>
              <option value="unverified">Unverified revocation</option>
            </select>
            <button type="button" className="clear-filters" disabled={!searchTerm && !statusFilter}
              onClick={() => {
                setSearchTerm('')
                setStatusFilter('')
                searchField.current?.focus()
              }}>Clear filters</button>
          </div>
          <div className="overflow-x-auto">
            <table aria-label="Certificate inventory" role="table" className="record-table inventory-table min-w-full divide-y divide-line">
              <thead className="bg-canvas">
                <tr>
                  {columns.map(({ key, label }) => {
                    const direction = sort.column === key ? sort.direction : undefined
                    const Icon = direction === undefined ? ArrowUpDown : direction === 'ascending' ? ArrowUp : ArrowDown
                    return <th key={key} scope="col" aria-sort={direction} className="inventory-sort">
                      <button type="button" onClick={() => sortBy(key)}>{label}<Icon size={14} aria-hidden="true" /></button>
                    </th>
                  })}
                  <th scope="col" className="actions-heading px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="bg-surface divide-y divide-line">
                {filteredCertificates.length === 0 && <tr><td colSpan={6}>
                  <div className="empty-state"><Search size={24} /><strong>{certificates.length ? 'No matching records in Inventory' : 'No records in Inventory'}</strong>
                    <p>{certificates.length ? 'Clear the filters or check Step CA for other certificates.' : 'Check Archive or Step CA for other certificates.'}</p>
                  </div>
                </td></tr>}
                {filteredCertificates.map(cert => {
                  const identity = `${cert.cn}, ${cert.serial ? `serial ${cert.serial}` : 'serial unavailable'}`
                  return (
                    <tr key={cert.id} className="hover:bg-canvas">
                      <td data-label="Certificate" className="px-4 py-2.5 text-sm font-medium text-ink">
                        {cert.cn}
                        <div className="mt-1 text-xs font-normal text-subtle">
                          <span className={cert.serial ? 'sr-only' : 'block'}>Serial number </span>
                          <code className="select-text">{cert.serial || 'Unavailable'}</code>
                        </div>
                      </td>
                      <td data-label="Status" className="px-4 py-2.5">
                        <div className="flex items-center">
                          {getStatusIcon(cert.status)}
                          <span className="ml-2 text-sm text-ink first-letter:uppercase">{recordedStatus(cert)}</span>
                        </div>
                        {cert.key_delivery === 'failed' && <p className="mt-1 text-xs font-semibold text-danger">Key delivery failed</p>}
                        <p className="mt-1 max-w-48 text-xs text-subtle empty:hidden">{revocationAdvice(cert, canEdit)}</p>
                      </td>
                      <td data-label="Expires" className="px-4 py-2.5 text-sm text-ink">
                        <InventoryDate value={cert.not_after} />
                      </td>
                      <td data-label="Days left" className="px-4 py-2.5">
                        <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${getExpiryColor(cert.not_after)}`}>
                          {formatDaysLeft(cert.not_after)}
                        </span>
                      </td>
                      <td data-label="Created" className="px-4 py-2.5 text-sm text-subtle">
                        <InventoryDate value={cert.created_at} />
                      </td>
                      <td data-label="Actions" className="px-4 py-2.5 text-sm font-medium">
                        <div className="inventory-actions">
                          {canEdit && cert.status === 'active' && (
                            <Link href={cert.key_strategy === 'server' ? `/issue?renew=${encodeURIComponent(cert.id)}` : '/sign-csr'}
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
                              onClick={event => {
                                if (writePending.current || writing) return
                                detailsOpener.current = event.currentTarget
                                setSelectedCertId(cert.id)
                              }}
                              className="record-action text-body aria-disabled:cursor-wait aria-disabled:opacity-70"
                              aria-label={`Details for ${identity}`}
                            >
                              Details
                            </button>
                            {canEdit && cert.status === 'active' && cert.serial && (
                              <button
                                type="button"
                                aria-disabled={writing}
                                onClick={() => handleRevoke(cert)}
                                className="record-action text-danger aria-disabled:cursor-wait aria-disabled:opacity-70"
                                aria-label={`Revoke certificate for ${identity}`}
                              >
                                Revoke
                              </button>
                            )}
                            {canEdit && (cert.status === 'revoked' ||
                              getExpiryStatus(cert.not_after) === 'expired') && (
                              <button
                                type="button"
                                aria-disabled={writing}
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
              </tbody>
            </table>
          </div>
        </div>}

        {/* Certificate Details Modal */}
        {selectedCert && (
          <Modal titleId="certificate-title" onClose={() => setSelectedCertId(null)}>
            <div className="mt-3 [overflow-wrap:anywhere]">
              <div className="flex items-center justify-between mb-4">
                <h2 id="certificate-title" className="text-base font-semibold text-ink">Certificate Details</h2>
                <button aria-label="Close dialog"
                  onClick={() => setSelectedCertId(null)}
                  className="record-action text-subtle hover:text-body"
                >
                  <X className="h-6 w-6" aria-hidden="true" />
                </button>
              </div>
              <div className="space-y-3">
                <div>
                  <p className="text-sm font-medium text-subtle">Common Name</p>
                  <p className="text-sm text-ink">{selectedCert.cn}</p>
                </div>
                <div>
                  <p className="text-sm font-medium text-subtle">Serial number</p>
                  <div className="flex flex-wrap items-center gap-x-2"><code>{selectedCert.serial || 'Unavailable'}</code>
                    {selectedCert.serial && <button className="record-action text-brand" onClick={() => copyToClipboard(selectedCert.serial)}>Copy</button>}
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
                  <p className="text-body">Step UI cannot recover the private key. {revocationAdvice(selectedCert, canEdit)}</p>
                </div>}
                <div>
                  <p className="text-sm font-medium text-subtle">Expires</p>
                  <p className="text-sm text-ink">{formatDate(selectedCert.not_after)}</p>
                </div>
                <div>
                  <p className="text-sm font-medium text-subtle">Issued by</p>
                  <p className="text-sm text-ink">{selectedCert.owner || 'Unknown'}</p>
                </div>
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
                  onClick={() => setSelectedCertId(null)}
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
