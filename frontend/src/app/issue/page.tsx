'use client'

import { SigningStatus, useSigningOperation } from '@/components/SigningOperation'
import { PageTitle } from '@/app/navigation'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.
// 2026-11-14: REV03 - Default public certificate retention from saved CA settings; preserve user overrides.

import { Suspense, useEffect, useRef, useState, type ReactNode } from 'react'
import { useForm, useWatch, type UseFormRegisterReturn } from 'react-hook-form'
import { certificateApi, type Certificate, type CASettings, IssueRequest, publicApiEndpoint } from '@/lib/api'
import { Shield, Download } from 'lucide-react'
import { toast } from 'react-hot-toast'
import { downloadBase64File, formatCertificateSerial, formatDate } from '@/lib/utils'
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

type IssuanceFailure =
  | { kind: 'delivery_failed' | 'inventory_failed'; message: string; serial: string }
  | { kind: 'unconfirmed'; message: string }

const issuanceFailureDescription = {
  delivery_failed: 'The CA issued the certificate, but Step UI could not prepare the private key bundle.',
  inventory_failed: 'The CA issued the certificate, but Step UI could not save it in Inventory.',
}
const serverRevocationAdvice = /(?:[,:;\p{Pd}]\s*)?\b(?:please\s+)?revoke this serial (?:at the CA|in Inventory before trying again)\b[\s.,:;!?…\p{Pd}]*/giu
const checkInventoryAdvice = 'Check Inventory before trying again.'
const nameLineBreaks = /[\r\n\u0085\u2028\u2029]/

function trimCommonName(value: string) {
  return value.replace(/^[\s\u0085]+|[\s\u0085]+$/g, '')
}

function isSingleCommonName(value: string, original?: string) {
  const name = trimCommonName(value)
  return name.length > 0 && !nameLineBreaks.test(name) && (value === original || !name.includes(','))
}

function applyDNSSuffix(value: string, domain: string) {
  const host = trimCommonName(value).replace(/\.+$/, '')
  if (!host) return undefined

  const normalizedHost = host.toLowerCase()
  const normalizedDomain = domain.toLowerCase()
  const append = normalizedHost !== normalizedDomain && !normalizedHost.endsWith(`.${normalizedDomain}`)
  return { name: append ? `${host}.${domain}` : host, append }
}

function UnconfirmedIssuanceAdvice({ message }: { message: string }) {
  const detail = message === `Issuance was not confirmed. ${checkInventoryAdvice}` ? '' : message
  const instruction = /\bCheck (Inventory) before trying again\b/i.exec(detail)
  if (instruction) {
    const start = instruction.index + 'Check '.length
    const end = start + instruction[1].length
    return <p className="mt-1">{detail.slice(0, start)}<Link href="/inventory" className="underline">{instruction[1]}</Link>{detail.slice(end)}</p>
  }
  return <>
    {detail && <p className="mt-1">{detail}</p>}
    <p className="mt-1">Check <Link href="/inventory" className="underline">Inventory</Link> before trying again.</p>
  </>
}

function WrappingNameField({ field, value, placeholder, descriptionId, invalid, dnsSuffix }: {
  field: UseFormRegisterReturn
  value: string
  placeholder: string
  descriptionId: string
  invalid?: boolean
  dnsSuffix?: string
}) {
  const suffixId = `${field.name}-suffix`
  return (
    <div className="mt-1 flex">
      <div className="wrapping-name-field min-w-0 flex-1" data-value={value}>
        <textarea
          {...field}
          id={field.name}
          rows={1}
          placeholder={placeholder}
          spellCheck={false}
          aria-describedby={dnsSuffix ? `${descriptionId} ${suffixId}` : descriptionId}
          aria-invalid={invalid}
          className={dnsSuffix ? 'rounded-r-none' : undefined}
        />
      </div>
      {dnsSuffix && <span id={suffixId}
        className="inline-flex max-w-[50%] items-center break-all rounded-r-md border border-l-0 border-control bg-canvas px-3 font-mono text-subtle">
        <span className="sr-only">DNS suffix </span>.{dnsSuffix}
      </span>}
    </div>
  )
}

function CertificatePage({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-3xl [overflow-wrap:anywhere]">
        <header className="page-heading"><PageTitle>{title}</PageTitle></header>
        {children}
      </div>
    </div>
  )
}

export default function IssueCertificate() {
  const fallback = <CertificatePage title="Certificate">
    <p role="status" className="p-4">Loading certificate form…</p>
  </CertificatePage>
  return <Suspense fallback={fallback}><IssueOrRenew /></Suspense>
}

function IssueOrRenew() {
  const renewalId = useSearchParams().get('renew')
  if (renewalId !== null) return <Renewal key={renewalId} id={renewalId} />
  return <CertificatePage title="Issue New Certificate">
    <IssuanceDefaults>{settings => <IssueCertificateForm settings={settings} />}</IssuanceDefaults>
  </CertificatePage>
}

function RecoveryStatus({ id }: { id: string }) {
  const flow = useSigningOperation('renew:' + id)
  return <SigningStatus flow={flow} kind="renew" readOnly />
}

function Renewal({ id }: { id: string }) {
  const [source, setSource] = useState<Certificate | null>(null)
  const [error, setError] = useState('')
  const [continueReissue, setContinueReissue] = useState(false)

  useEffect(() => {
    let current = true
    if (!id) {
      setError('Choose a certificate to reissue from Inventory.')
      return
    }
    certificateApi.getCertificate(id).then(({ certificate }) => {
      if (!current) return
      if (certificate.serial_conflict) {
        setError('Serial conflict. Ask the CA administrator to verify the certificates and keys.')
      } else if (certificate.status !== 'active' || certificate.archived_at) {
        setError('Only active, unarchived certificates can be reissued.')
      } else if (certificate.key_strategy !== 'server') {
        setError('Submit a fresh CSR for a client-managed key.')
      } else {
        setSource(certificate)
      }
    }).catch(() => { if (current) setError('Could not load the certificate to reissue.') })
    return () => { current = false }
  }, [id])

  if (error || !source) return <CertificatePage title="Certificate">
    {error && <RecoveryStatus id={id} />}
    {error
      ? <div role="alert" className="error-panel">{error} <Link href="/inventory" className="underline">Back to inventory</Link></div>
      : <p role="status" className="p-4">Loading certificate to reissue…</p>}
  </CertificatePage>
  if (source.key_delivery === 'failed' && !continueReissue) {
    return (
      <CertificatePage title="Review recovery options">
        <RecoveryStatus id={id} />
        <section className="panel space-y-3 p-4 text-sm text-body" aria-labelledby="recovery-certificate">
          <div>
            <h2 id="recovery-certificate" className="font-semibold text-ink">{source.cn}</h2>
            <p className="text-xs text-subtle">Original serial</p>
            <code className="block text-ink">{formatCertificateSerial(source) || 'Unavailable'}</code>
          </div>
          <p><strong className="text-danger">Key delivery failed.</strong> Step UI cannot recover the original private key.</p>
          <div>
            <h3 className="font-semibold text-ink">Recommended recovery</h3>
            <p><OriginalRevocation serial={source.serial} linkToInventory={false} /> After revocation, open Issue Certificate if you still need a certificate.</p>
          </div>
          <p>Reissuing creates a separate certificate. The original can remain active until you revoke it separately.</p>
          <div className="flex flex-wrap gap-2">
            <Link href="/inventory" className="inline-flex min-h-11 items-center rounded-md bg-action px-3 font-medium text-white hover:bg-action-hover">Open Inventory</Link>
            <button type="button" className="record-action border border-control font-medium"
              onClick={() => setContinueReissue(true)}>Continue to reissue anyway</button>
          </div>
        </section>
      </CertificatePage>
    )
  }
  return <CertificatePage title="Reissue with a new key">
    <IssuanceDefaults>{settings => <IssueCertificateForm settings={settings} source={source} />}</IssuanceDefaults>
  </CertificatePage>
}

function OriginalRevocation({ serial, linkToInventory = true }: { serial: string; linkToInventory?: boolean }) {
  if (!serial) return <>Find the original serial in Step CA and use the step CLI to revoke it promptly.</>
  return <>Revoke the original serial promptly in {linkToInventory
    ? <Link href="/inventory" className="font-medium text-brand underline">Inventory</Link>
    : 'Inventory'}.</>
}

function IssueCertificateForm({ settings, source }: { settings: CASettings | null; source?: Certificate }) {
  const [terminalEndpoint, setTerminalEndpoint] = useState('')
  const [prepareTerminal, setPrepareTerminal] = useState(true)
  const maxDays = settings?.max_validity_days
  const defaultDays = settings?.default_validity_days ?? 0
  const [loading, setLoading] = useState(false)
  const dnsSuffix = !source && settings?.append_dns_suffix
    ? settings.default_dns_suffix?.trim().replace(/^\.+|\.+$/g, '') ?? ''
    : ''
  const [downloadData, setDownloadData] = useState<{
    data: string
    filename: string
    mime_type: string
    terminal?: TerminalTicket
    requestedTerminal: boolean
    format: 'pem' | 'pfx'
  } | null>(null)

  const [lastFailure, setFailure] = useState<IssuanceFailure | null>(null)
  const flow = useSigningOperation(source ? 'renew:' + source.id : 'issue', () => {
    setDownloadData(null)
    setFailure(null)
  })
  const conflict = flow.operation?.serial_conflict
  const failure = !conflict && flow.operation?.state === (lastFailure?.kind === 'unconfirmed' ? 'unknown' : lastFailure?.kind) ? lastFailure : null
  const statusOnly = flow.blocked || flow.needsDecision
  const [downloadStarted, setDownloadStarted] = useState(false)
  const resultSection = useRef<HTMLElement>(null)
  const sourceHeading = useRef<HTMLHeadingElement>(null)
  const originalKeyFailed = source?.key_delivery === 'failed'
  useEffect(() => {
    if (originalKeyFailed && document.activeElement === document.body) sourceHeading.current?.focus()
  }, [originalKeyFailed])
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
  const [commonName, alternativeNames] = useWatch({ control, name: ['cn', 'sans'] })
  const nameWithSuffix = dnsSuffix && isSingleCommonName(commonName)
    ? applyDNSSuffix(commonName, dnsSuffix)
    : null

  useEffect(() => {
    if (window.location.protocol === 'https:') {
      publicApiEndpoint('api/terminal-download').then(endpoint => {
        if (new URL(endpoint).protocol === 'https:') setTerminalEndpoint(endpoint)
      }).catch(() => { /* The browser download still works with a split or unavailable API. */ })
    }
  }, [])

  const onSubmit = async (data: FormData) => {
    const commonName = source?.cn === data.cn ? data.cn : trimCommonName(data.cn)
    const cn = dnsSuffix ? applyDNSSuffix(commonName, dnsSuffix)?.name : commonName
    if (!cn) return
    if (warning && !window.confirm(warning + " Replace this bundle?")) return
    const attempt = await flow.begin()
    if (!attempt) return
    setFailure(null)
    setDownloadData(null)
    setLoading(true)
    try {
      const sans = data.sans
        .split(nameLineBreaks)
        .flatMap(line => line.split(','))
        .map(san => san.trim())
        .filter(san => san.length > 0)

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
        ? await certificateApi.renewCertificate(source.id, request, attempt.headers)
        : await certificateApi.issueCertificate(request, attempt.headers)
      const outcome = attempt.success(response)
      if (!outcome) return
      setDownloadStarted(false)
      setDownloadData({ ...response.download, requestedTerminal: Boolean(request.terminal_download), format: request.format })
      if (outcome === 'confirmed') toast.success(source ? 'Replacement certificate issued' : 'Certificate issued successfully!')
    } catch (error: any) {
      const state = attempt.failure(error)
      if (!state) return
      const problem = error.response?.data
      const code: unknown = problem?.code
      if (state === 'rejected') {
        toast.error(problem?.error || 'Check the request and submit again.')
      } else if (code === 'delivery_failed' || code === 'inventory_failed') {
        // Keep the cause. The UI supplies the revocation advice for the available serial.
        const message = typeof problem.error === 'string' ? problem.error.trim() : ''
        const cause = message.replace(serverRevocationAdvice, ' ').split(' Check Inventory → Operations')[0].trim()
        setFailure({
          kind: code,
          message: cause === issuanceFailureDescription[code] ? '' : cause,
          serial: problem.certificate?.serial || problem.serial || '',
        })
      } else {
        const message = typeof problem === 'string' ? problem : problem?.error
        setFailure({ kind: 'unconfirmed', message: typeof message === 'string' ? message.trim() : '' })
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

  const identifyAtCA = `identify the ${source ? 'replacement' : 'issued certificate'} in the Step CA that issued it. Verify the serial before revoking it with the step CLI.`
  const originalResult = source && <>
    <h3 className="font-semibold text-ink">Original</h3>
    <p className="text-xs text-subtle">Serial number</p>
    <code className="block text-ink">{formatCertificateSerial(source) || 'Unavailable'}</code>
    {originalKeyFailed
      ? <p><strong className="text-danger">Key delivery failed.</strong> <OriginalRevocation serial={source.serial}
          linkToInventory={failure?.kind === 'inventory_failed'} /></p>
      : <p>The original is unchanged. Leave it in place.</p>}
  </>

  return (
    <>
      <div className="panel">
        {source && <div className="space-y-2 border-b border-line px-4 py-3 text-sm text-body">
          <div>
            <h2 ref={sourceHeading} tabIndex={originalKeyFailed ? -1 : undefined}
              className="font-semibold text-ink">{source.cn}</h2>
            <p className="text-xs text-subtle">Original serial</p>
            <code className="block text-ink">{formatCertificateSerial(source) || 'Unavailable'}</code>
            <p className="text-xs text-subtle">Expires {formatDate(source.not_after)}</p>
          </div>
          <p>Step UI generates a new private key and saves a separate record. The original is not automatically revoked.</p>
          {!conflict && !failure && !downloadData && (originalKeyFailed
            ? <p><strong className="text-danger">Original key delivery failed.</strong> <OriginalRevocation serial={source.serial} /></p>
            : <p>Install and test the replacement before revoking the original.</p>)}
        </div>}
        <form onSubmit={statusOnly ? event => {
          event.preventDefault()
          if (flow.operation && !flow.checking) void flow.check(flow.operation.key)
        } : handleSubmit(onSubmit)} className="p-4 space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {/* Common Name */}
            <div>
              <label htmlFor="cn" className="block text-sm font-medium text-body">
                Common Name (CN) *
              </label>
              <WrappingNameField field={register('cn', {
                required: 'Common Name is required',
                validate: value => {
                  if (!isSingleCommonName(value, source?.cn)) return 'Enter one common name on a single line.'
                  return !dnsSuffix || Boolean(applyDNSSuffix(value, dnsSuffix)) || 'Enter a common name with more than just dots.'
                },
              })} value={commonName} placeholder={dnsSuffix ? 'server01' : 'example.com'}
                descriptionId="cn-help" invalid={Boolean(errors.cn)}
                dnsSuffix={nameWithSuffix?.append === false ? undefined : dnsSuffix} />
              {errors.cn
                ? <p id="cn-help" role="alert" className="mt-1 text-sm text-danger">{errors.cn.message}</p>
                : <p id="cn-help" className="mt-1 text-sm text-subtle">
                    Enter one name.
                    {nameWithSuffix && <span className="mt-1 block">
                      Certificate name <code className="text-ink">{nameWithSuffix.name}</code>
                    </span>}
                  </p>}
            </div>

            {/* Subject Alternative Names */}
            <div>
              <label htmlFor="sans" className="block text-sm font-medium text-body">
                Subject Alternative Names (SANs)
              </label>
              <WrappingNameField field={register('sans')} value={alternativeNames} placeholder="api.example.com" descriptionId="sans-help" />
              <p id="sans-help" className="mt-1 text-sm text-subtle">
                Separate additional names with commas or line breaks.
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
                <KeyTypeOptions compact={Boolean(source)} />
              </select>
              <p id="key-type-help" className="mt-1 text-sm text-subtle">
                {source && 'ECDSA P-384 is recommended. '}Choose ML-DSA when your CA, service and clients support post-quantum signatures.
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
          <div className="flex flex-wrap justify-end gap-3">
            <Link
              href={source ? '/inventory' : '/'}
              className="px-4 py-2 border border-control rounded-md shadow-sm text-sm font-medium text-body bg-surface hover:bg-canvas"
            >
              Cancel
            </Link>

            <button
              type="submit"
              disabled={loading || (statusOnly && (!flow.operation || flow.checking))}
              className="px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-action hover:bg-action-hover disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {loading ? 'Issuing…' : statusOnly ? 'Check status' : flow.operation?.state === 'completed' ? (source ? 'Issue another replacement' : 'Issue another certificate') : source ? 'Reissue with a new key' : 'Issue Certificate'}
            </button>
          </div>
        </form>
      </div>

      <SigningStatus flow={flow} kind={source ? 'renew' : 'issue'} awaitingFiles={loading} filesOpen={!!downloadData} detailed={!!failure} />
      {failure && (
        <section ref={resultSection} tabIndex={-1} role="alert" className="error-panel mt-3 scroll-mt-3 text-sm">
          {failure.kind === 'unconfirmed' ? (
            <>
              <h2 className="font-semibold">Unable to confirm issuance</h2>
              <strong>Outcome unknown. Do not issue again.</strong>
              {flow.operation?.serial ? <p>Check Operations. Do not retry or act on the unverified number.</p>
                : <UnconfirmedIssuanceAdvice message={failure.message} />}
              <p className="mt-1">
                If the Inventory result is missing or unclear, ask a CA administrator to check whether the CA issued
                a certificate for this request before retrying. Verify the issuer and public key before taking action.
                {source && ' Leave a working original in place.'}
              </p>
              {originalKeyFailed && <div className="mt-3 space-y-1 border-t border-danger-line pt-3 text-body">{originalResult}</div>}
            </>
          ) : (
            <>
              <h2 className="font-semibold">{failure.kind === 'inventory_failed' ? 'Certificate could not be saved to Inventory' : 'Key bundle unavailable'}</h2>
              <div className="mt-2 grid gap-3 text-body sm:grid-cols-2">
                <div className="space-y-1">
                  <h3 className="font-semibold text-ink">{source ? 'Replacement' : 'Issued certificate'}</h3>
                  <p className="text-xs text-subtle">Serial number</p>
                  <code className="block text-ink">{failure.serial || 'Unavailable'}</code>
                  <p>{issuanceFailureDescription[failure.kind]}</p>
                  {failure.message && <p>{failure.message}</p>}
                  <p>{failure.serial
                    ? failure.kind === 'delivery_failed'
                      ? <>Revoke this serial in <Link href="/inventory" className="font-medium text-brand underline">Inventory</Link> before retrying.</>
                      : 'Check Operations and verify the result with the CA. Do not retry. Only if the key is lost, revoke the verified new serial.'
                    : failure.kind === 'delivery_failed'
                      ? <>Confirm the new serial in <Link href="/inventory" className="font-medium text-brand underline">Inventory</Link> before revoking it there. If you cannot confirm it there, ask a CA administrator to {identifyAtCA}</>
                      : <>Ask a CA administrator to {identifyAtCA} Check Operations. Do not retry. Only revoke if the key is lost.</>}</p>
                </div>
                {originalResult && <div className="space-y-1 border-t border-danger-line pt-3 sm:border-l sm:border-t-0 sm:pl-3 sm:pt-0">{originalResult}</div>}
              </div>
            </>
          )}
        </section>
      )}

      {/* Download Section */}
      {downloadData && (
        <section ref={resultSection} tabIndex={-1} aria-labelledby="issued-certificate-title"
          className={conflict ? 'panel mt-3 scroll-mt-3 p-4' : 'mt-3 scroll-mt-3 bg-success-soft border border-success-line rounded-lg p-4'}>
          {conflict ? <>
            <h2 id="issued-certificate-title" className="font-semibold text-danger">Serial conflict. Save the bundle securely. Do not install it.</h2>
            <p>{warning || 'Bundle download started.'}</p>
          </> : (
            <div className="flex items-center">
              <Shield className="h-8 w-8 text-success" />
              <div className="ml-4">
                <h2 id="issued-certificate-title" className="text-lg font-medium text-success">{source ? 'Replacement certificate issued' : 'Certificate Issued Successfully!'}</h2>
                <p className="text-sm text-success">
                  {warning || 'Bundle download started. Keep your private key in a safe place.'}
                </p>
              </div>
            </div>
          )}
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
          {!conflict && source && (originalKeyFailed
            ? <p className="mt-2 text-sm text-body"><strong className="text-danger">Original key delivery failed.</strong> <OriginalRevocation serial={source.serial} /></p>
            : <p className="mt-2 text-sm text-body">Install and test the replacement before revoking the original.</p>)}
          {downloadData.terminal && <TerminalDownload key={downloadData.terminal.expires_at}
            endpoint={terminalEndpoint} ticket={downloadData.terminal} filename={downloadData.filename} />}
          {downloadData.requestedTerminal && !downloadData.terminal && <p role="status" className="mt-2 text-sm text-body">
            A terminal command is unavailable for this bundle. Save the ZIP using the browser download.
          </p>}
          {!conflict && <div className="mt-4 p-4 bg-success-soft rounded-md">
            <h4 className="text-sm font-medium text-success mb-2">Installation Instructions:</h4>
            <ul className="text-sm text-success space-y-1">
              <li>• Extract the downloaded ZIP file</li>
              <li>• Use <code className="bg-success-soft px-1 rounded">fullchain.pem</code> as your certificate</li>
              <li>{downloadData.format === 'pfx'
                ? 'Import cert.p12 with the password you entered.'
                : 'Store privkey.pem securely. This is your copy of the private key.'}</li>
              <li>• See README.txt for detailed installation instructions</li>
            </ul>
          </div>}
        </section>
      )}
    </>
  )
}
