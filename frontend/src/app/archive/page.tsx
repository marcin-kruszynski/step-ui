'use client'

import { PageTitle } from '@/app/navigation'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.

// 2026-10-24: Certificate archive.
// Archived certificates remain in the database and retain their CA status.

import { useEffect, useState } from 'react'
import { certificateApi, Certificate } from '@/lib/api'
import { formatDate } from '@/lib/utils'
import { Archive, RotateCcw, Search } from 'lucide-react'
import { toast } from 'react-hot-toast'

import { useAuth } from '@/contexts/AuthContext'

export default function CertificateArchive() {
  const { admin } = useAuth()
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [loadError, setLoadError] = useState(false)
  const [loading, setLoading] = useState(true)
  const [restoringId, setRestoringId] = useState<string | null>(null)
  const [searchTerm, setSearchTerm] = useState('')

  const loadCertificates = async () => {
    try {
      const response = await certificateApi.listArchivedCertificates({
        limit: 500,
      })

      setCertificates(response.certificates || [])
      setLoadError(false)
    } catch (error) {
      setLoadError(true)
      console.error('Failed to load archive:', error)
      toast.error('Failed to load certificate archive')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadCertificates()
  }, [])

  const handleRestore = async (cert: Certificate) => {
    if (
      !confirm(
        `Restore ${cert.cn} to the certificate inventory?\n\n` +
        'This will NOT renew the certificate or reverse its revocation.'
      )
    ) {
      return
    }

    setRestoringId(cert.id)

    try {
      await certificateApi.restoreCertificate(cert.id)
      toast.success('Certificate restored to inventory')
      await loadCertificates()
    } catch (error: any) {
      console.error('Failed to restore certificate:', error)
      toast.error(
        error.response?.data?.error ||
        'Failed to restore certificate'
      )
    } finally {
      setRestoringId(null)
    }
  }

  const filteredCertificates = certificates.filter((cert) => {
    const search = searchTerm.toLowerCase()

    return (
      cert.cn.toLowerCase().includes(search) ||
      (cert.serial || '').toLowerCase().includes(search)
    )
  })

  if (loading) {
    return (
      <div className="loading-area">
        <p role="status">Loading…</p>
      </div>
    )
  }

  if (loadError) return <div className="error-panel" role="alert">
    Could not load the certificate archive. <button onClick={loadCertificates}>Try again</button>
  </div>

  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-7xl">

        <header className="page-heading">
          <PageTitle>Certificate archive</PageTitle>
          <span className="record-count" role="status">{searchTerm ? `${filteredCertificates.length} of ${certificates.length}` : certificates.length} archived</span>
        </header>
        <div className="panel overflow-hidden">
          <div className="list-toolbar">
            <label className="search-field">
              <Search size={16} aria-hidden="true" />
              <span className="sr-only">Search archived certificates by name or serial number</span>
              <input type="search" placeholder="Search by name or serial" value={searchTerm} onChange={event => setSearchTerm(event.target.value)} />
            </label>
            <p className="text-sm text-subtle">Restoring a certificate preserves its validity and revocation status.</p>
          </div>
          {filteredCertificates.length === 0 ? (
            <div className="p-5 text-center">
              <Archive className="mx-auto h-6 w-6 text-subtle" />

              <h2 className="mt-2 text-base font-semibold text-ink">
                {searchTerm
                  ? 'No matching certificates'
                  : 'No archived certificates'}
              </h2>

              <p className="mt-2 text-subtle">
                {searchTerm
                  ? 'Try another search term.'
                  : 'Expired and revoked certificates can be archived from Inventory.'}
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table role="table" className="record-table min-w-full divide-y divide-line">
                <thead className="bg-canvas">
                  <tr>
                    {[
                      'Certificate',
                      'Status',
                      'Expiration',
                      'Archived',
                      'Actions',
                    ].map((heading) => (
                      <th scope="col"
                        key={heading}
                        className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider"
                      >
                        {heading}
                      </th>
                    ))}
                  </tr>
                </thead>

                <tbody className="bg-surface divide-y divide-line">
                  {filteredCertificates.map((cert) => (
                    <tr key={cert.id}>
                      <td data-label="Certificate" className="px-4 py-2.5">
                        <div className="text-sm font-medium text-ink">
                          {cert.cn}
                        </div>

                        <div className="text-xs text-subtle font-mono break-all mt-1">
                          Serial: {cert.serial || 'Unavailable'}
                        </div>
                      </td>

                      <td data-label="Status" className="px-4 py-2.5 text-sm">
                        <span className="capitalize">
                          {cert.status}
                        </span>
                        {cert.key_delivery === 'failed' && <p className="mt-1 text-xs font-medium text-danger">Key delivery failed</p>}
                      </td>

                      <td data-label="Expiration" className="px-4 py-2.5 text-sm text-body">
                        {formatDate(cert.not_after)}
                      </td>

                      <td data-label="Archived" className="px-4 py-2.5 text-sm text-body">
                        {cert.archived_at
                          ? formatDate(cert.archived_at)
                          : 'Unknown'}
                      </td>

                      <td data-label="Actions" className="px-4 py-2.5">
                        <div className="flex flex-wrap gap-2 mb-2">
                          {cert.has_retained_certificate && (
                            <button type="button" onClick={() => certificateApi.downloadRetainedCertificate(cert.id).catch(() => toast.error('Certificate download failed'))}
                              className="text-sm text-brand hover:underline">Download certificate</button>
                          )}
                          {cert.has_retained_chain && (
                            <button type="button" onClick={() => certificateApi.downloadRetainedChain(cert.id).catch(() => toast.error('Chain download failed'))}
                              className="text-sm text-brand hover:underline">Download chain</button>
                          )}
                        </div>
                        {admin?.role === 'admin' && (<button
                          type="button"
                          onClick={() => handleRestore(cert)}
                          disabled={restoringId !== null}
                          className="inline-flex items-center gap-2 text-brand hover:underline disabled:opacity-50 text-sm font-medium"
                        >
                          <RotateCcw className="h-4 w-4" />

                          {restoringId === cert.id
                            ? 'Restoring...'
                            : 'Restore'}
                        </button>)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
