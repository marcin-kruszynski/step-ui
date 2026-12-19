'use client'

import { PageTitle } from '@/app/navigation'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.
// 2026-11-14: REV03 - Default public certificate retention from saved CA settings; preserve user overrides.

import { Suspense, useEffect, useRef, useState } from 'react'
import { useForm, useWatch } from 'react-hook-form'
import { certificateApi, type Certificate, type CASettings, IssueRequest, publicApiEndpoint } from '@/lib/api'
import { Shield, Download } from 'lucide-react'
import { toast } from 'react-hot-toast'
import { downloadBase64File, formatDate } from '@/lib/utils'
import Link from 'next/link'
import { useSearchParams } from 'next/navigation'
import TerminalDownload, { type TerminalTicket } from '@/components/TerminalDownload'
import KeyTypeOptions from '@/components/KeyTypeOptions'
import IssuanceDefaults from '@/components/IssuanceDefaults'
import ValidityOptions from '@/components/ValidityOptions'
import { useRegisterNavigationGuard } from '@/lib/navigation-guard'
import { validatePFXPassword } from '@/lib/pfx'

interface FormData {
  cn: string
  sans: string
  not_after_days: number
  key_type: IssueRequest['key_type']
  format: 'pem' | 'pfx'
  pfx_password?: string
  retain_certificate: boolean
}

export default function IssueCertificate() {
  return <Suspense fallback={<p role="status" className="p-4">Loading certificate form…</p>}><IssueOrRenew /></Suspense>
}

function IssueOrRenew() {
  const renewalId = useSearchParams().get('renew')
  if (renewalId !== null) return <Renewal key={renewalId} id={renewalId} />
  return <IssuanceDefaults>{settings => <IssueCertificateForm settings={settings} />}</IssuanceDefaults>
}

function Renewal({ id }: { id: string }) {
  const [source, setSource] = useState<Certificate | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let current = true
    if (!id) {
      setError('Choose a certificate from inventory to renew.')
      return
    }
    certificateApi.getCertificate(id).then(({ certificate }) => {
      if (!current) return
      if (certificate.status !== 'active' || certificate.archived_at) {
        setError('Only active, unarchived certificates can be renewed.')
      } else if (certificate.key_strategy !== 'server') {
        setError('Submit a fresh CSR to renew a client-managed key.')
      } else {
        setSource(certificate)
      }
    }).catch(() => { if (current) setError('Could not load the certificate to renew.') })
    return () => { current = false }
  }, [id])

  if (error) return <div role="alert" className="error-panel">{error} <Link href="/inventory" className="underline">Back to inventory</Link></div>
  if (!source) return <p role="status" className="p-4">Loading certificate to renew…</p>
  return <IssuanceDefaults>{settings => <IssueCertificateForm settings={settings} source={source} />}</IssuanceDefaults>
}

function IssueCertificateForm({ settings, source }: { settings: CASettings | null; source?: Certificate }) {
  const [terminalEndpoint, setTerminalEndpoint] = useState('')
  const [prepareTerminal, setPrepareTerminal] = useState(true)
  const maxDays = settings?.max_validity_days
  const defaultDays = settings?.default_validity_days ?? 0
  const [loading, setLoading] = useState(false)
  const defaultDNSSuffix = settings?.default_dns_suffix
  const appendDNSSuffix = !source && settings?.append_dns_suffix
  const [downloadData, setDownloadData] = useState<{
    data: string
    filename: string
    mime_type: string
    terminal?: TerminalTicket
    requestedTerminal: boolean
    format: 'pem' | 'pfx'
  } | null>(null)

  const [failure, setFailure] = useState<{ message: string; serial: string; inInventory: boolean } | null>(null)
  const [downloadStarted, setDownloadStarted] = useState(false)
  const resultSection = useRef<HTMLElement>(null)
  useEffect(() => {
    const section = resultSection.current
    if (!section) return
    section.focus({ preventScroll: true })
    section.scrollIntoView({ block: 'start', behavior: 'instant' })
  }, [downloadData, failure])

  const warning = downloadData && !downloadStarted ? 'Save the bundle before leaving to keep your browser copy of the private key.' : null
  useRegisterNavigationGuard(warning)

  const {
    register,
    handleSubmit,
    control,
    formState: { errors },
  } = useForm<FormData>({
    defaultValues: {
      cn: source?.cn ?? '',
      sans: source?.sans?.join(', ') ?? '',
      not_after_days: source ? source.requested_validity_days ?? 0 : defaultDays,
      key_type: source ? source.key_type || 'rsa-2048' : settings?.default_key_type ?? 'ec-p384',
      format: 'pem',
      retain_certificate: source ? source.has_retained_certificate || source.has_retained_chain : settings?.retain_certificates ?? false,
    },
  })

  const format = useWatch({ control, name: 'format' })

  useEffect(() => {
    if (window.location.protocol === 'https:') {
      publicApiEndpoint('api/terminal-download').then(endpoint => {
        if (new URL(endpoint).protocol === 'https:') setTerminalEndpoint(endpoint)
      }).catch(() => { /* The browser download still works with a split or unavailable API. */ })
    }
  }, [])

  const onSubmit = async (data: FormData) => {
    if (warning && !window.confirm(warning + " Replace this bundle?")) return
    setFailure(null)
    setDownloadData(null)
    setLoading(true)
    try {
      // Parse SANs from comma-separated string
      const sans = data.sans
        .split(',')
        .map(san => san.trim())
        .filter(san => san.length > 0)

      const cn = appendDNSSuffix && defaultDNSSuffix
        ? `${data.cn.replace(/\.+$/, '')}.${defaultDNSSuffix}`
        : data.cn

      const request: IssueRequest = {
        cn,
        terminal_download: Boolean(terminalEndpoint && prepareTerminal),
        sans: sans.length ? Array.from(new Set([cn, ...sans])) : [],
        not_after_days: data.not_after_days,
        key_type: data.key_type,
        format: data.format,
        pfx_password: data.format === 'pfx' ? data.pfx_password : undefined,
        retain_certificate: data.retain_certificate,
      }

      const response = source
        ? await certificateApi.renewCertificate(source.id, request)
        : await certificateApi.issueCertificate(request)
      setDownloadStarted(false)
      setDownloadData({ ...response.download, requestedTerminal: Boolean(request.terminal_download), format: request.format })
      toast.success(source ? 'Replacement certificate issued' : 'Certificate issued successfully!')
    } catch (error: any) {
      const problem = error.response?.data
      if (problem?.code === 'delivery_failed' || problem?.code === 'inventory_failed') {
        setFailure({
          message: problem.error,
          serial: problem.certificate?.serial ?? problem.serial,
          inInventory: problem.code === 'delivery_failed',
        })
      } else {
        toast.error(problem?.error || 'Unable to confirm issuance. Check Inventory before trying again.')
      }
    } finally {
      setLoading(false)
    }
  }

  const handleDownload = () => {
    if (downloadData) {
      downloadBase64File(downloadData.data, downloadData.filename, downloadData.mime_type)
      setDownloadStarted(true)
    }
  }

  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-3xl">
        <header className="page-heading">
          <PageTitle>{source ? 'Renew certificate' : 'Issue New Certificate'}</PageTitle>
        </header>

        <div className="panel">
          {source && <div className="border-b border-line px-4 py-3 text-sm text-body">
            <p className="font-semibold text-ink">{source.cn}</p>
            <p>Expires {formatDate(source.not_after)} · Serial <span className="break-all font-mono">{source.serial || 'Unavailable'}</span></p>
            <p className="mt-1">Renewal issues a replacement with a new private key. The original certificate stays in inventory.</p>
          </div>}
          <form onSubmit={handleSubmit(onSubmit)} className="p-4 space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              {/* Common Name */}
              <div>
                <label htmlFor="cn" className="block text-sm font-medium text-body">
                  Common Name (CN) *
                </label>
                {appendDNSSuffix && defaultDNSSuffix ? (
                  <div className="mt-1 flex rounded-md shadow-sm">
                    <input
                      id="cn"
                      {...register('cn', { required: 'Common Name is required' })}
                      type="text"
                      className="flex-1 min-w-0 block w-full border-control rounded-l-md focus:ring-brand focus:border-brand sm:text-sm"
                      placeholder="server01"
                    />
                    <span className="inline-flex items-center px-3 border border-l-0 border-control bg-canvas text-subtle rounded-r-md sm:text-sm font-mono max-w-[50%] break-all">
                      .{defaultDNSSuffix}
                    </span>
                  </div>
                ) : (
                  <input
                    id="cn"
                    {...register('cn', { required: 'Common Name is required' })}
                    type="text"
                    className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
                    placeholder="example.com"
                  />
                )}
                {errors.cn && (
                  <p className="mt-1 text-sm text-danger">{errors.cn.message}</p>
                )}
              </div>

              {/* Subject Alternative Names */}
              <div>
                <label htmlFor="sans" className="block text-sm font-medium text-body">
                  Subject Alternative Names (SANs)
                </label>
                <input
                  id="sans"
                  {...register('sans')}
                  type="text"
                  className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
                  placeholder="www.example.com, api.example.com, *.example.com"
                />
                <p className="mt-1 text-sm text-subtle">
                  Comma-separated list of additional domain names
                </p>
              </div>

              {/* Key Type */}
              <div>
                <label htmlFor="key_type" className="block text-sm font-medium text-body">
                  Generated key type
                </label>
                <select
                  id="key_type"
                  aria-describedby="key-type-help"
                  {...register('key_type')}
                  className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
                >
                  <KeyTypeOptions />
                </select>
                <p id="key-type-help" className="mt-1 text-sm text-subtle">
                  Choose ML-DSA when your CA, service and clients support post-quantum signatures.
                </p>
              </div>

              {/* Validity Period */}
              <div>
                <label htmlFor="not_after_days" className="block text-sm font-medium text-body">
                  Validity Period (Days){maxDays !== undefined && ` · CA maximum: ${maxDays} whole days`}
                </label>
                {source ? <>
                  <input id="not_after_days" type="number" min={0} max={maxDays ?? 106751} step={1} required
                    {...register('not_after_days', { valueAsNumber: true })} aria-describedby="renew-validity-help"
                    className="mt-1 block w-full border-control rounded-md shadow-sm sm:text-sm" />
                  <p id="renew-validity-help" className="mt-1 text-sm text-subtle">Use 0 for the CA default.</p>
                </> : (
                  <select
                    id="not_after_days"
                    {...register('not_after_days', { valueAsNumber: true })}
                    className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
                  >
                    <ValidityOptions maxDays={maxDays} defaultDays={defaultDays} />
                  </select>
                )}
              </div>
            </div>

            {/* Output Format */}
            <fieldset>
              <legend className="block text-sm font-medium text-body">Output format</legend>
              <div className="format-options">
                <label className="flex items-center">
                  <input
                    {...register('format')}
                    type="radio"
                    value="pem"
                    className="h-4 w-4 text-brand focus:ring-brand border-control"
                  />
                  <span className="ml-2 text-sm text-body">PEM bundle <small>Certificate, chain and private key</small></span>
                </label>
                <label className="flex items-center">
                  <input
                    {...register('format')}
                    type="radio"
                    value="pfx"
                    className="h-4 w-4 text-brand focus:ring-brand border-control"
                  />
                  <span className="ml-2 text-sm text-body">PFX bundle <small>Password-protected PKCS#12 file</small></span>
                </label>
              </div>
            </fieldset>

            {/* PFX Password */}
            {format === 'pfx' && (
              <div>
                <label htmlFor="pfx_password" className="block text-sm font-medium text-body">
                  PFX Password
                </label>
                <input
                  id="pfx_password"
                  {...register('pfx_password', { shouldUnregister: true, validate: validatePFXPassword })}
                  type="password"
                  className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
                  placeholder="Enter password for PFX file"
                />
                {errors.pfx_password && (
                  <p className="mt-1 text-sm text-danger">{errors.pfx_password.message}</p>
                )}
              </div>
            )}

            {/* Submit Button */}
              <label className="flex items-start gap-2 text-sm text-body mb-4">
                <input type="checkbox" {...register('retain_certificate')} className="mt-1" />
                <span>Retain public certificate and intermediate-chain PEM for later download. The inventory stores only public certificates and chains.</span>
              </label>
            {terminalEndpoint ? <label className="mb-4 flex items-start gap-2 text-sm text-body">
              <input type="checkbox" className="mt-1" checked={prepareTerminal} onChange={event => setPrepareTerminal(event.target.checked)} />
              <span>Prepare a one-time terminal download (valid for 5 minutes).</span>
            </label> : <p className="mb-4 text-sm text-body">Open the UI and API over HTTPS to enable one-time terminal downloads.</p>}
            <div className="flex justify-end space-x-3">
              <Link
                href={source ? '/inventory' : '/'}
                className="px-4 py-2 border border-control rounded-md shadow-sm text-sm font-medium text-body bg-surface hover:bg-canvas"
              >
                Cancel
              </Link>

              <button
                type="submit"
                disabled={loading}
                className="px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-action hover:bg-action-hover disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {loading ? 'Issuing…' : source ? 'Renew certificate' : 'Issue Certificate'}
              </button>
            </div>
          </form>
        </div>

        {failure && (
          <section ref={resultSection} tabIndex={-1} role="alert" className="error-panel mt-3">
            <h2 className="font-semibold">{source ? 'Replacement certificate issued' : 'Certificate issued'} — key unavailable</h2>
            <p>{failure.message}</p>
            <p>Serial: <code className="break-all">{failure.serial}</code></p>
            {source && <p>The original certificate is unchanged.</p>}
            {failure.inInventory && <Link href="/inventory" className="underline">Open Inventory</Link>}
          </section>
        )}

        {/* Download Section */}
        {downloadData && (
          <section ref={resultSection} tabIndex={-1} aria-labelledby="issued-certificate-title"
            className="mt-3 scroll-mt-3 bg-success-soft border border-success-line rounded-lg p-4">
            <div className="flex items-center">
              <Shield className="h-8 w-8 text-success" />
              <div className="ml-4">
                <h2 id="issued-certificate-title" className="text-lg font-medium text-success">{source ? 'Replacement certificate issued' : 'Certificate Issued Successfully!'}</h2>
                <p className="text-sm text-success">
                  {warning || 'Bundle download started. Keep your private key in a safe place.'}
                </p>
              </div>
            </div>
            <div className="mt-4">
              <button
                onClick={handleDownload}
                className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md text-white bg-success-fill hover:brightness-90"
              >
                <Download className="h-4 w-4 mr-2" />
                Download Certificate Bundle
              </button>
            </div>
            <p className="mt-2 text-sm text-body">You can download the browser copy again until you leave or refresh this result.</p>
            {downloadData.terminal && <TerminalDownload key={downloadData.terminal.expires_at}
              endpoint={terminalEndpoint} ticket={downloadData.terminal} filename={downloadData.filename} />}
            {downloadData.requestedTerminal && !downloadData.terminal && <p role="status" className="mt-2 text-sm text-body">
              A terminal command is unavailable for this bundle. Save the ZIP using the browser download.
            </p>}
            <div className="mt-4 p-4 bg-success-soft rounded-md">
              <h4 className="text-sm font-medium text-success mb-2">Installation Instructions:</h4>
              <ul className="text-sm text-success space-y-1">
                <li>• Extract the downloaded ZIP file</li>
                <li>• Use <code className="bg-success-soft px-1 rounded">fullchain.pem</code> as your certificate</li>
                <li>{downloadData.format === 'pfx'
                  ? 'Import cert.p12 with the password you entered.'
                  : 'Store privkey.pem securely. This is your copy of the private key.'}</li>
                <li>• See README.txt for detailed installation instructions</li>
              </ul>
            </div>
          </section>
        )}
      </div>
    </div>
  )
}
