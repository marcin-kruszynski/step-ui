'use client'

import { PageTitle } from '@/app/navigation'

import { copyToClipboard } from '@/lib/copy-to-clipboard'
import Modal from '@/components/Modal'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.

import { useEffect, useState } from 'react'
import { certificateApi, Certificate } from '@/lib/api'
import { formatDate, formatDaysLeft, getExpiryStatus } from '@/lib/utils'
import { Archive, Shield, CheckCircle, Clock, Search, ArrowDown, ArrowUp, ArrowUpDown, RotateCcw, X } from 'lucide-react'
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
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })

function compareCertificates(a: Certificate, b: Certificate, column: SortColumn) {
  if (column === 'cn' || column === 'status') return collator.compare(a[column], b[column])
  const field = column === 'days_left' ? 'not_after' : column
  return Date.parse(a[field]) - Date.parse(b[field])
}

export default function Inventory() {
  const { admin } = useAuth()
  const canEdit = admin?.role === 'admin'
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [loadError, setLoadError] = useState(false)
  const [loading, setLoading] = useState(true)
  const [searchTerm, setSearchTerm] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [selectedCert, setSelectedCert] = useState<Certificate | null>(null)

  const [sort, setSort] = useState<{ column: SortColumn; direction: SortDirection }>({ column: 'created_at', direction: 'descending' })

  function sortBy(column: SortColumn) {
    setSort(previous => ({
      column,
      direction: previous.column === column && previous.direction === 'ascending' ? 'descending' : 'ascending',
    }))
  }

  const loadCertificates = async () => {
    try {
      const response = await certificateApi.listCertificates({ limit: 0 })
      setCertificates(response.certificates || [])
      setLoadError(false)
    } catch (error) {
      setLoadError(true)
      console.error('Failed to load certificates:', error)
      toast.error('Failed to load certificates')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadCertificates()
  }, [])

  const handleRevoke = async (cert: Certificate) => {
    if (!confirm(`Are you sure you want to revoke certificate for ${cert.cn} (serial ${cert.serial || "unavailable"})?`)) {
      return
    }

    try {
      await certificateApi.revokeCertificate(cert.id)
      toast.success('Certificate revoked successfully!')
      loadCertificates()
    } catch (error: any) {
      console.error('Failed to revoke certificate:', error)
      toast.error(error.response?.data?.error || 'Failed to revoke certificate')
    }
  }


  // 2026-10-24: Manually archive revoked or expired certificates.
  const handleArchive = async (cert: Certificate) => {
    if (
      !confirm(
        `Archive certificate for ${cert.cn}?\n\n` +
        'This removes it from Inventory but preserves its history. ' +
        'You can restore it later.'
      )
    ) {
      return
    }

    try {
      await certificateApi.archiveCertificate(cert.id)
      toast.success('Certificate archived successfully!')
      await loadCertificates()
    } catch (error: any) {
      console.error('Failed to archive certificate:', error)
      toast.error(
        error.response?.data?.error ||
        'Failed to archive certificate'
      )
    }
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

  if (loading) {
    return (
      <div className="loading-area">
        <p role="status">Loading…</p>
      </div>
    )
  }

  if (loadError) return <div className="error-panel" role="alert">
    Could not load the certificate inventory. <button onClick={loadCertificates}>Try again</button>
  </div>

  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-7xl">
        <header className="page-heading">
          <PageTitle>Certificate inventory</PageTitle>
          <span className="record-count" role="status">{searchTerm || statusFilter ? `${filteredCertificates.length} of ${certificates.length}` : certificates.length} {certificates.length === 1 ? 'certificate' : 'certificates'}</span>
        </header>
        <div className="panel">
          <div className="list-toolbar inventory-filters" role="search" aria-label="Filter inventory">
            <label className="search-field">
              <Search size={16} aria-hidden="true" />
              <span className="sr-only">Search certificates by common name, SAN or serial</span>
              <input id="search" type="search" value={searchTerm} onChange={event => setSearchTerm(event.target.value)}
                placeholder="Search by CN, SAN or serial" />
            </label>
            <select id="status" aria-label="Certificate status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
              <option value="">All statuses</option>
              <option value="active">Active</option>
              <option value="revoked">Revoked</option>
              <option value="expired">Expired</option>
              <option value="unverified">Unverified revocation</option>
            </select>
            <button type="button" className="clear-filters" disabled={!searchTerm && !statusFilter}
              onClick={() => { setSearchTerm(''); setStatusFilter('') }}>Clear filters</button>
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
                  <div className="empty-state"><Search size={24} /><strong>{certificates.length ? 'No matching certificates' : 'No certificates in inventory'}</strong>
                    <p>{certificates.length ? 'Try a different search or clear the filters.' : 'Issued certificates will appear here.'}</p>
                  </div>
                </td></tr>}
                {filteredCertificates.map((cert: Certificate) => (
                  <tr key={cert.id} className="hover:bg-canvas">
                    <td data-label="Certificate" className="px-4 py-2.5 text-sm font-medium text-ink">
                      {cert.cn}
                      {cert.key_delivery === 'failed' && <div className="mt-1 break-all font-mono text-xs text-subtle">
                        Serial: {cert.serial}
                      </div>}
                    </td>
                    <td data-label="Status" className="px-4 py-2.5 whitespace-nowrap">
                      <div className="flex items-center">
                        {getStatusIcon(cert.status)}
                        <span className="ml-2 text-sm text-ink capitalize">{cert.status}</span>
                      </div>
                      {cert.key_delivery === 'failed' && <p className="mt-1 text-xs font-medium text-danger">Key delivery failed</p>}
                    </td>
                    <td data-label="Expires" className="px-4 py-2.5 whitespace-nowrap text-sm text-ink">
                      {formatDate(cert.not_after)}
                    </td>
                    <td data-label="Days left" className="px-4 py-2.5 whitespace-nowrap">
                      <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${getExpiryColor(cert.not_after)}`}>
                        {formatDaysLeft(cert.not_after)}
                      </span>
                    </td>
                    <td data-label="Created" className="px-4 py-2.5 whitespace-nowrap text-sm text-subtle">
                      {formatDate(cert.created_at)}
                    </td>
                    <td data-label="Actions" className="px-4 py-2.5 whitespace-nowrap text-sm font-medium">
                      <div className="flex space-x-2">
                        {canEdit && cert.status === 'active' && (
                          <>
                            {cert.key_strategy !== 'server' ? (
                              <Link href="/sign-csr" title="Renew with a new CSR" className="text-brand">Sign CSR</Link>
                            ) : (
                              <Link href={`/issue?renew=${encodeURIComponent(cert.id)}`}
                                aria-label={`Renew certificate for ${cert.cn}`} className="renew-link text-brand" title="Renew Certificate">
                                <RotateCcw className="h-4 w-4" />
                              </Link>
                            )}
                            <button
                              onClick={() => handleRevoke(cert)}
                              className="text-danger hover:text-danger"
                              title="Revoke Certificate"
                            >
                              <X className="h-4 w-4" />
                            </button>
                          </>
                        )}
                        {/* 2026-10-24: Archive only revoked or expired certificates. */}
                        {canEdit && (cert.status === 'revoked' ||
                          getExpiryStatus(cert.not_after) === 'expired') && (
                          <button
                            type="button"
                            onClick={() => handleArchive(cert)}
                            className="text-warning hover:text-warning"
                            title="Archive Certificate"
                            aria-label={`Archive certificate ${cert.cn}`}
                          >
                            <Archive className="h-4 w-4" />
                          </button>
                        )}
                        <button
                          onClick={() => setSelectedCert(cert)}
                          className="text-body hover:text-ink"
                          title="View Details"
                        >
                          <Shield className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Certificate Details Modal */}
        {selectedCert && (
          <Modal titleId="certificate-title" onClose={() => setSelectedCert(null)}>
            <div className="mt-3">
              <div className="flex items-center justify-between mb-4">
                <h3 id="certificate-title" className="text-base font-semibold text-ink">Certificate Details</h3>
                <button aria-label="Close dialog"
                  onClick={() => setSelectedCert(null)}
                  className="text-subtle hover:text-body"
                >
                  <X className="h-6 w-6" />
                </button>
              </div>
              <div className="space-y-3">
                <div>
                  <label className="text-sm font-medium text-subtle">Common Name</label>
                  <p className="text-sm text-ink">{selectedCert.cn}</p>
                </div>
                {selectedCert.sans && selectedCert.sans.length > 0 && (
                  <div>
                    <label className="text-sm font-medium text-subtle">Subject Alternative Names</label>
                    <ul className="text-sm text-ink">
                      {selectedCert.sans.map((san, index) => (
                        <li key={index}>• {san}</li>
                      ))}
                    </ul>
                  </div>
                )}
                <div>
                  <label className="text-sm font-medium text-subtle">Status</label>
                  <p className="text-sm text-ink capitalize">{selectedCert.status}</p>
                </div>
                {selectedCert.key_delivery === 'failed' && <p className="text-sm text-danger">
                  Key delivery failed. Step UI could not prepare the bundle and cannot recover the private key.
                  {selectedCert.status === 'active' && ' An administrator should revoke this serial before issuing a replacement.'}
                </p>}
                <div>
                  <label className="text-sm font-medium text-subtle">Expires</label>
                  <p className="text-sm text-ink">{formatDate(selectedCert.not_after)}</p>
                </div>
                <div>
                  <label className="text-sm font-medium text-subtle">Issued by</label>
                  <p className="text-sm text-ink">{selectedCert.owner || 'Unknown'}</p>
                </div>
                <div>
                  <label className="text-sm font-medium text-subtle">Serial number</label>
                  <div className="flex items-center gap-2"><code className="break-all">{selectedCert.serial || 'Unavailable'}</code>
                    {selectedCert.serial && <button className="text-brand" onClick={() => copyToClipboard(selectedCert.serial)}>Copy</button>}
                  </div>
                </div>
                <div>
                  <label className="text-sm font-medium text-subtle">Key Strategy</label>
                  <p className="text-sm text-ink">{selectedCert.key_strategy}</p>
                </div>
                <div>
                  <label className="text-sm font-medium text-subtle">Created</label>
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
                  onClick={() => setSelectedCert(null)}
                  className="px-4 py-2 border border-control rounded-md shadow-sm text-sm font-medium text-body bg-surface hover:bg-canvas"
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
