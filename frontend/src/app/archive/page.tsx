'use client'

import { PageTitle } from '@/app/navigation'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.

// 2026-10-24: Certificate archive.
// Archived certificates remain in the database and retain their CA status.

import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { certificateApi, Certificate } from '@/lib/api'
import { formatDate } from '@/lib/utils'
import { Archive, RotateCcw, Search } from 'lucide-react'
import { toast } from 'react-hot-toast'

import { useInventoryAccount } from '@/lib/inventory-account'
import { useAuth } from '@/contexts/AuthContext'

type LoadState = 'loading' | 'ready' | 'error' | 'retrying'

export default function CertificateArchive() {
  const { admin } = useAuth()
  const { staleAccount, accountWarning } = useInventoryAccount(admin)
  const canRestore = admin?.role === 'admin' && !staleAccount
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [loadState, setLoadState] = useState<LoadState>('loading')
  const [refreshFailedAfterRestore, setRefreshFailedAfterRestore] = useState(false)
  const [restoringId, setRestoringId] = useState<string | null>(null)
  const [searchTerm, setSearchTerm] = useState('')
  const searchField = useRef<HTMLInputElement>(null)
  const listPanel = useRef<HTMLDivElement>(null)
  const retryControl = useRef<HTMLButtonElement>(null)
  const retryPending = useRef(false)
  const restorePending = useRef(false)
  const focusAfterLoad = useRef<'search' | 'retry' | null>(null)

  useLayoutEffect(() => {
    const focus = focusAfterLoad.current
    focusAfterLoad.current = null
    if (!focus || document.activeElement !== document.body) return
    const target = focus === 'retry' ? retryControl.current : searchField.current
    target?.focus()
  }, [certificates, loadState])

  const loadCertificates = async ({ afterRestore = false, retryButton }: {
    afterRestore?: boolean
    retryButton?: HTMLButtonElement
  } = {}) => {
    if (retryButton) {
      if (retryPending.current) return
      retryPending.current = true
      retryButton.focus()
      setLoadState('retrying')
    }

    try {
      const response = await certificateApi.listArchivedCertificates({
        limit: 500,
      })

      const active = document.activeElement
      if ((afterRestore && listPanel.current?.contains(active)) || active === retryButton) focusAfterLoad.current = 'search'
      setCertificates(response.certificates || [])
      setRefreshFailedAfterRestore(false)
      setLoadState('ready')
    } catch (error) {
      if (afterRestore) {
        setRefreshFailedAfterRestore(true)
        if (listPanel.current?.contains(document.activeElement)) focusAfterLoad.current = 'retry'
      }
      setLoadState('error')
      console.error('Failed to load archive:', error)
    } finally {
      if (retryButton) retryPending.current = false
    }
  }

  useEffect(() => {
    loadCertificates()
  }, [])

  const handleRestore = async (cert: Certificate) => {
    if (!canRestore || restorePending.current || restoringId !== null) return
    if (
      !confirm(
        `Restore ${cert.cn} to the certificate inventory?\nSerial number\n${cert.serial || 'Unavailable'}\n\n` +
        'This will NOT renew the certificate or reverse its revocation.'
      )
    ) {
      return
    }

    restorePending.current = true
    setRestoringId(cert.id)

    try {
      await certificateApi.restoreCertificate(cert.id)
      toast.success('Certificate restored to inventory')
      await loadCertificates({ afterRestore: true })
    } catch (error: any) {
      console.error('Failed to restore certificate:', error)
      toast.error(
        error.response?.data?.error ||
        'Failed to restore certificate'
      )
    } finally {
      restorePending.current = false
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

  const retrying = loadState === 'retrying'

  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-7xl">

        <header className="page-heading">
          <PageTitle>Certificate archive</PageTitle>
          <span className="record-count" role="status">
            {loadState === 'ready'
              ? <>{searchTerm ? `${filteredCertificates.length} of ${certificates.length}` : certificates.length} archived</>
              : <span aria-hidden="true" className="invisible">0 archived</span>}
          </span>
        </header>
        {staleAccount && <p ref={accountWarning} tabIndex={-1} role="alert" className="p-3 text-sm text-danger">
          Account changed. Restore to Inventory is unavailable. Reload this page and check your account before continuing.
        </p>}
        {loadState === 'loading' ? (
          <div className="panel loading-area"><p role="status">Loading…</p></div>
        ) : loadState !== 'ready' ? (
          <div className="error-panel mt-0 flex flex-wrap items-center justify-between gap-3">
            <p role={retrying ? 'status' : 'alert'}>
              {refreshFailedAfterRestore && 'Certificate restored to inventory. '}
              {retrying ? (refreshFailedAfterRestore ? 'Reloading the list…' : 'Loading…') : refreshFailedAfterRestore
                ? 'Could not refresh the certificate archive. Try again reloads the list.'
                : 'Could not load the certificate archive.'}
            </p>
            <button ref={retryControl} type="button" aria-disabled={retrying}
              className="record-action border border-control bg-surface px-3 text-body aria-disabled:cursor-wait aria-disabled:opacity-70"
              onClick={event => loadCertificates({ retryButton: event.currentTarget })}>Try again</button>
          </div>
        ) : <div ref={listPanel} className="panel overflow-hidden">
          <div className="list-toolbar">
            <label className="search-field">
              <Search size={16} aria-hidden="true" />
              <span className="sr-only">Search archived certificates by name or serial number</span>
              <input ref={searchField} type="search" placeholder="Search by name or serial" value={searchTerm} onChange={event => setSearchTerm(event.target.value)} />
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
                        {canRestore && (<button
                          type="button"
                          onClick={() => handleRestore(cert)}
                          aria-disabled={restoringId !== null}
                          className="record-action gap-2 text-sm font-medium text-brand aria-disabled:cursor-not-allowed aria-disabled:opacity-50"
                        >
                          <RotateCcw className="h-4 w-4" aria-hidden="true" />

                          {restoringId === cert.id
                            ? 'Restoring…'
                            : 'Restore'}
                          <span className="sr-only"> {cert.cn}, {cert.serial ? `serial ${cert.serial}` : 'serial unavailable'}</span>
                        </button>)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>}
      </div>
    </div>
  )
}
