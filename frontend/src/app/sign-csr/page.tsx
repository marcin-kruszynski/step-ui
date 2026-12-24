'use client'

import { SigningStatus, useSigningOperation } from '@/components/SigningOperation'
import { PageTitle } from '@/app/navigation'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.
// 2026-11-14: REV03 - Default public certificate retention from saved CA settings; preserve user overrides.

import { useEffect, useRef, useState } from 'react'
import { useForm } from 'react-hook-form'
import { certificateApi, type CASettings, SignCSRRequest } from '@/lib/api'
import { FileText, Upload } from 'lucide-react'
import { toast } from 'react-hot-toast'
import Link from 'next/link'
import IssuanceDefaults from '@/components/IssuanceDefaults'
import ValidityOptions from '@/components/ValidityOptions'
import { useRegisterNavigationGuard } from '@/lib/navigation-guard'

interface FormData {
  csr_pem: string
  not_after_days: number
  retain_certificate: boolean
}

export default function SignCSR() {
  return <IssuanceDefaults>{settings => <SignCSRForm settings={settings} />}</IssuanceDefaults>
}

function SignCSRForm({ settings }: { settings: CASettings | null }) {
  const maxDays = settings?.max_validity_days
  const defaultDays = settings?.default_validity_days ?? 0
  const [loading, setLoading] = useState(false)
  const [certData, setCertData] = useState<{
    cert_pem: string
    chain_pem: string
  } | null>(null)

  const [pending, setPending] = useState<string[]>([])
  const flow = useSigningOperation('csr', () => {
    setCertData(null)
    setPending([])
  })
  const conflict = flow.operation?.serial_conflict
  const statusOnly = flow.needsDecision
  const resultHeading = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    if (certData) resultHeading.current?.focus()
  }, [certData])

  const warning = pending.length ? 'Download the signed files before leaving: ' + pending.join(', ') : null
  useRegisterNavigationGuard(warning)

  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors },
  } = useForm<FormData>({
    defaultValues: {
      csr_pem: '',
      not_after_days: defaultDays,
      retain_certificate: settings?.retain_certificates ?? false,
    },
  })

  const onSubmit = async (data: FormData) => {
    if (flow.blocked) return
    if (warning && !window.confirm(warning + ". Replace these files?")) return
    const attempt = await flow.begin()
    if (!attempt) return
    setCertData(null)
    setPending([])
    setLoading(true)
    try {
      const request: SignCSRRequest = {
        csr_pem: data.csr_pem,
        not_after_days: data.not_after_days,
        retain_certificate: data.retain_certificate,
      }

      const response = await certificateApi.signCSR(request, attempt.headers)
      const outcome = attempt.success(response)
      if (!outcome) return
      setPending(data.retain_certificate ? [] : ['certificate.pem', ...(response.chain_pem ? ['chain.pem'] : [])])
      setCertData({
        cert_pem: response.cert_pem,
        chain_pem: response.chain_pem,
      })
      if (outcome === 'confirmed') toast.success('CSR signed successfully!')
    } catch (error) {
      attempt.failure(error)
    } finally {
      setLoading(false)
    }
  }

  const handleFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    if (file) {
      const reader = new FileReader()
      reader.onload = (e) => {
        const content = e.target?.result
        if (typeof content === 'string') {
          toast.success('Loaded ' + file.name)
          setValue('csr_pem', content, {
            shouldValidate: true,
            shouldDirty: true,
            shouldTouch: true,
          })
        }
      }
      reader.onerror = () => toast.error("Could not read " + file.name)
      reader.readAsText(file)
      event.target.value = ''
    }
  }

  const downloadCert = (content: string, filename: string) => {
    const blob = new Blob([content], { type: 'application/x-pem-file' })
    const url = window.URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
    window.URL.revokeObjectURL(url)
    setPending(files => files.filter(file => file !== filename))
  }

  return (
    <div className="bg-canvas">
      <div className="page-shell max-w-3xl">
        <header className="page-heading">
          <PageTitle>Sign a CSR</PageTitle>
        </header>

        <div className="panel">
          <form onSubmit={statusOnly ? event => { event.preventDefault() } : handleSubmit(onSubmit)} className="p-4 space-y-3">
            {/* CSR Input */}
            <div>
              <label htmlFor="csr_pem" className="block text-sm font-medium text-body">
                Certificate Signing Request (CSR) *
              </label>
              <div className="mt-1">
                <textarea id="csr_pem"
                  {...register('csr_pem', { required: 'CSR is required' })}
                  rows={6}
                  className="block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm font-mono"
                  placeholder="-----BEGIN CERTIFICATE REQUEST-----
MIIB...
-----END CERTIFICATE REQUEST-----"
                />
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-3">
                <label className="inline-flex items-center px-3 py-2 border border-control shadow-sm text-sm leading-4 font-medium rounded-md text-body bg-surface hover:bg-canvas cursor-pointer focus-within:ring-2 focus-within:ring-brand">
                  <Upload className="h-4 w-4 mr-2" />
                  Upload CSR File
                  <input
                    type="file"
                    accept=".pem,.csr,.txt"
                    onChange={handleFileUpload}
                    className="sr-only"
                  />
                </label>
                <span className="text-sm text-subtle">
                  Or paste the CSR content directly
                </span>
              </div>
              {errors.csr_pem && (
                <p className="mt-1 text-sm text-danger">{errors.csr_pem.message}</p>
              )}
            </div>

            {/* Validity Period */}
            <div>
              <label htmlFor="not_after_days" className="block text-sm font-medium text-body">
                Validity Period (Days){maxDays !== undefined && ` · CA maximum: ${maxDays} whole days`}
              </label>
              <select
                id="not_after_days"
                {...register('not_after_days', { valueAsNumber: true })}
                className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
              >
                <ValidityOptions maxDays={maxDays} defaultDays={defaultDays} />
              </select>
            </div>

            {/* Submit Button */}
              <label className="flex items-start gap-2 text-sm text-body mb-4">
                  <input type="checkbox" {...register('retain_certificate')} className="mt-1" />
                  <span>Retain signed public certificate and intermediate-chain PEM for later download. No private keys are stored.</span>
                </label>
            <div className="flex justify-end space-x-3">
              <Link
                href="/"
                className="px-4 py-2 border border-control rounded-md shadow-sm text-sm font-medium text-body bg-surface hover:bg-canvas"
              >
                Cancel
              </Link>

                <button
                type="submit"
                disabled={loading || flow.blocked || statusOnly}
                className="px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-action hover:bg-action-hover disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {statusOnly ? 'Review signing result' : loading ? 'Signing...' : flow.operation?.state === 'completed' ? 'Sign another CSR' : 'Sign CSR'}
              </button>
            </div>
          </form>
        </div>

        <SigningStatus flow={flow} kind="csr" awaitingFiles={loading} filesOpen={!!certData} />
        {/* Certificate Output */}
        {certData && (
          <div className={conflict ? 'panel mt-3 p-4' : 'mt-3 bg-success-soft border border-success-line rounded-lg p-4'}>
            {conflict ? <>
              <h2 ref={resultHeading} tabIndex={-1} className="font-semibold text-danger">Serial conflict. Save the files securely. Do not install them.</h2>
              {warning && <p>{warning}</p>}
            </> : (
              <div className="flex items-center">
                <FileText className="h-8 w-8 text-success" />
                <div className="ml-4">
                  <h2 ref={resultHeading} tabIndex={-1} className="text-lg font-medium text-success">CSR Signed Successfully!</h2>
                  <p className="text-sm text-success">
                    {warning || 'Your signed certificate is ready.'}
                  </p>
                </div>
              </div>
            )}
            <div className="mt-4 space-y-4">
              <div>
                <h4 className="text-sm font-medium text-success mb-2">Certificate:</h4>
                <div className="bg-surface border border-success-line rounded-md p-3">
                  <pre className="text-xs text-body whitespace-pre-wrap break-all">
                    {certData.cert_pem}
                  </pre>
                </div>
                <button
                  onClick={() => downloadCert(certData.cert_pem, 'certificate.pem')}
                  className="mt-2 inline-flex items-center px-3 py-1 border border-transparent text-sm font-medium rounded text-success bg-success-soft hover:bg-success-soft"
                >
                  Download Certificate
                </button>
              </div>
              <div>
                <h4 className="text-sm font-medium text-success mb-2">Certificate Chain:</h4>
                <div className="bg-surface border border-success-line rounded-md p-3">
                  <pre className="text-xs text-body whitespace-pre-wrap break-all">
                    {certData.chain_pem}
                  </pre>
                </div>
                <button
                  onClick={() => downloadCert(certData.chain_pem, 'chain.pem')}
                  className="mt-2 inline-flex items-center px-3 py-1 border border-transparent text-sm font-medium rounded text-success bg-success-soft hover:bg-success-soft"
                >
                  Download Chain
                </button>
              </div>
            </div>
            {!conflict && <div className="mt-4 p-4 bg-success-soft rounded-md">
              <h4 className="text-sm font-medium text-success mb-2">Installation Instructions:</h4>
              <ul className="text-sm text-success space-y-1">
                <li>• Save the certificate and chain to your server</li>
                <li>• Configure your web server to use the certificate</li>
                <li>• The private key should remain on the system that generated the CSR</li>
                <li>• Test the certificate with: <code className="bg-success-soft px-1 rounded">openssl x509 -in certificate.pem -text -noout</code></li>
              </ul>
            </div>}
          </div>
        )}
      </div>
    </div>
  )
}
