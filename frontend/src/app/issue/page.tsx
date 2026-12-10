'use client'

// 2026-11-14: Add optional public PEM retention and authenticated historical downloads.
// 2026-11-14: REV03 - Default public certificate retention from saved CA settings; preserve user overrides.

import { useEffect, useState } from 'react'
import { useForm, useWatch } from 'react-hook-form'
import { certificateApi, IssueRequest, publicApiEndpoint } from '@/lib/api'
import { Shield, Download, AlertCircle } from 'lucide-react'
import { toast } from 'react-hot-toast'
import { downloadBase64File } from '@/lib/utils'
import Link from 'next/link'
import TerminalDownload, { type TerminalTicket } from '@/components/TerminalDownload'
import ValidityOptions from '@/components/ValidityOptions'
import { useRegisterNavigationGuard } from '@/lib/navigation-guard'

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
  const [terminalEndpoint, setTerminalEndpoint] = useState('')
  const [prepareTerminal, setPrepareTerminal] = useState(true)
  const [maxDays, setMaxDays] = useState<number>()
  const [loading, setLoading] = useState(false)
  const [defaultDNSSuffix, setDefaultDNSSuffix] = useState('')
  const [appendDNSSuffix, setAppendDNSSuffix] = useState(false)
  const [downloadData, setDownloadData] = useState<{
    data: string
    filename: string
    mime_type: string
    terminal?: TerminalTicket
    requestedTerminal: boolean
    format: 'pem' | 'pfx'
  } | null>(null)

  const [downloaded, setDownloaded] = useState(false)
  const warning = downloadData && !downloaded ? 'Save the bundle before leaving to keep your browser copy of the private key.' : null
  useRegisterNavigationGuard(warning)

  const {
    register,
    handleSubmit,
    setValue,
    getFieldState,
    control,
    formState: { errors },
  } = useForm<FormData>({
    defaultValues: {
      cn: '',
      sans: '',
      not_after_days: 0,
      key_type: 'ec-p384',
      format: 'pem',
      retain_certificate: false,
    },
  })

  const format = useWatch({ control, name: 'format' })

  useEffect(() => {
    const loadIssuanceDefaults = async () => {
      try {
        const settings = await certificateApi.getCASettings()
        setMaxDays(settings.max_validity_days)
        setDefaultDNSSuffix(settings.default_dns_suffix || '')
        setAppendDNSSuffix(settings.append_dns_suffix || false)
        if (!getFieldState('retain_certificate').isDirty) {
          setValue('retain_certificate', settings.retain_certificates === true)
        }
      } catch (error) {
        console.error('Failed to load certificate issuance defaults:', error)
      }
    }

    if (window.location.protocol === 'https:') {
      publicApiEndpoint('api/terminal-download').then(endpoint => {
        if (new URL(endpoint).protocol === 'https:') setTerminalEndpoint(endpoint)
      }).catch(() => { /* The browser download still works with a split or unavailable API. */ })
    }
    loadIssuanceDefaults()
  }, [getFieldState, setValue])

  const onSubmit = async (data: FormData) => {
    if (warning && !window.confirm(warning + " Replace this bundle?")) return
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
        pfx_password: data.pfx_password,
        retain_certificate: data.retain_certificate,
      }

      const response = await certificateApi.issueCertificate(request)
      setDownloaded(false)
      setDownloadData({ ...response.download, requestedTerminal: Boolean(request.terminal_download), format: request.format })
      toast.success('Certificate issued successfully!')
    } catch (error: any) {
      console.error('Failed to issue certificate:', error)
      toast.error(error.response?.data?.error || 'Failed to issue certificate')
    } finally {
      setLoading(false)
    }
  }

  const handleDownload = () => {
    if (downloadData) {
      downloadBase64File(downloadData.data, downloadData.filename, downloadData.mime_type)
      setDownloaded(true)
    }
  }

  return (
    <div className="min-h-screen bg-gray-50">
      <div className="max-w-3xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <div className="mb-8">
          <div className="flex items-center">
            <Link
              href="/"
              className="text-blue-600 hover:text-blue-500 text-sm font-medium"
            >
              ← Back to Dashboard
            </Link>
          </div>
          <h1 className="mt-4 text-3xl font-bold text-gray-900">Issue New Certificate</h1>
          <p className="mt-2 text-gray-600">Create a new certificate with server-generated keypair</p>
        </div>

        <div className="bg-white rounded-lg shadow">
          <form onSubmit={handleSubmit(onSubmit)} className="p-6 space-y-6">
            {/* Common Name */}
            <div>
              <label htmlFor="cn" className="block text-sm font-medium text-gray-700">
                Common Name (CN) *
              </label>
              {appendDNSSuffix && defaultDNSSuffix ? (
                <div className="mt-1 flex rounded-md shadow-sm">
                  <input
                    {...register('cn', { required: 'Common Name is required' })}
                    type="text"
                    className="flex-1 min-w-0 block w-full border-gray-300 rounded-l-md focus:ring-blue-500 focus:border-blue-500 sm:text-sm"
                    placeholder="server01"
                  />
                  <span className="inline-flex items-center px-3 border border-l-0 border-gray-300 bg-gray-50 text-gray-500 rounded-r-md sm:text-sm font-mono">
                    .{defaultDNSSuffix}
                  </span>
                </div>
              ) : (
                <input
                  {...register('cn', { required: 'Common Name is required' })}
                  type="text"
                  className="mt-1 block w-full border-gray-300 rounded-md shadow-sm focus:ring-blue-500 focus:border-blue-500 sm:text-sm"
                  placeholder="example.com"
                />
              )}
              {errors.cn && (
                <p className="mt-1 text-sm text-red-600">{errors.cn.message}</p>
              )}
            </div>

            {/* Subject Alternative Names */}
            <div>
              <label htmlFor="sans" className="block text-sm font-medium text-gray-700">
                Subject Alternative Names (SANs)
              </label>
              <input
                {...register('sans')}
                type="text"
                className="mt-1 block w-full border-gray-300 rounded-md shadow-sm focus:ring-blue-500 focus:border-blue-500 sm:text-sm"
                placeholder="www.example.com, api.example.com, *.example.com"
              />
              <p className="mt-1 text-sm text-gray-500">
                Comma-separated list of additional domain names
              </p>
            </div>

            {/* Key Type */}
            <div>
              <label htmlFor="key_type" className="block text-sm font-medium text-gray-700">
                Key Type
              </label>
              <select
                id="key_type"
                aria-describedby="key-type-help"
                {...register('key_type')}
                className="mt-1 block w-full border-gray-300 rounded-md shadow-sm focus:ring-blue-500 focus:border-blue-500 sm:text-sm"
              >
                <option value="ec-p384">ECDSA P-384 (recommended)</option>
                <option value="rsa-3072">RSA-3072</option>
                <optgroup label="Post-quantum signatures">
                  <option value="ml-dsa-44">ML-DSA-44</option>
                  <option value="ml-dsa-65">ML-DSA-65</option>
                  <option value="ml-dsa-87">ML-DSA-87</option>
                </optgroup>
                <optgroup label="Compatibility">
                  <option value="ec-p256">ECDSA P-256</option>
                  <option value="rsa-2048">RSA-2048</option>
                </optgroup>
              </select>
              <p id="key-type-help" className="mt-1 text-sm text-gray-500">
                Choose ML-DSA when your CA, service and clients support post-quantum signatures.
              </p>
            </div>

            {/* Validity Period */}
            <div>
              <label htmlFor="not_after_days" className="block text-sm font-medium text-gray-700">
                Validity Period (Days){maxDays !== undefined && ` · CA maximum: ${maxDays} whole days`}
              </label>
              <select
                {...register('not_after_days', { valueAsNumber: true })}
                className="mt-1 block w-full border-gray-300 rounded-md shadow-sm focus:ring-blue-500 focus:border-blue-500 sm:text-sm"
              >
                <ValidityOptions maxDays={maxDays} />
              </select>
            </div>

            {/* Output Format */}
            <div>
              <label className="block text-sm font-medium text-gray-700">
                Output Format
              </label>
              <div className="mt-2 space-y-2">
                <label className="flex items-center">
                  <input
                    {...register('format')}
                    type="radio"
                    value="pem"
                    className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300"
                  />
                  <span className="ml-2 text-sm text-gray-700">PEM Bundle (cert.pem, chain.pem, privkey.pem)</span>
                </label>
                <label className="flex items-center">
                  <input
                    {...register('format')}
                    type="radio"
                    value="pfx"
                    className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300"
                  />
                  <span className="ml-2 text-sm text-gray-700">PFX/PKCS#12 Bundle</span>
                </label>
              </div>
            </div>

            {/* PFX Password */}
            {format === 'pfx' && (
              <div>
                <label htmlFor="pfx_password" className="block text-sm font-medium text-gray-700">
                  PFX Password
                </label>
                <input
                  {...register('pfx_password', {
                    required: format === 'pfx' ? 'PFX password is required' : false,
                  })}
                  type="password"
                  className="mt-1 block w-full border-gray-300 rounded-md shadow-sm focus:ring-blue-500 focus:border-blue-500 sm:text-sm"
                  placeholder="Enter password for PFX file"
                />
                {errors.pfx_password && (
                  <p className="mt-1 text-sm text-red-600">{errors.pfx_password.message}</p>
                )}
              </div>
            )}

            {/* Submit Button */}
              <label className="flex items-start gap-2 text-sm text-gray-700 mb-4">
                <input type="checkbox" {...register('retain_certificate')} className="mt-1" />
                <span>Retain public certificate and intermediate-chain PEM for later download. The inventory stores only public certificates and chains.</span>
              </label>
            {terminalEndpoint ? <label className="mb-4 flex items-start gap-2 text-sm text-gray-700">
              <input type="checkbox" className="mt-1" checked={prepareTerminal} onChange={event => setPrepareTerminal(event.target.checked)} />
              <span>Prepare a one-time terminal download (valid for 5 minutes).</span>
            </label> : <p className="mb-4 text-sm text-gray-600">Open the UI and API over HTTPS to enable one-time terminal downloads.</p>}
            <div className="flex justify-end space-x-3">
              <Link
                href="/"
                className="px-4 py-2 border border-gray-300 rounded-md shadow-sm text-sm font-medium text-gray-700 bg-white hover:bg-gray-50"
              >
                Cancel
              </Link>

              <button
                type="submit"
                disabled={loading}
                className="px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {loading ? 'Issuing...' : 'Issue Certificate'}
              </button>
            </div>
          </form>
        </div>

        {/* Download Section */}
        {downloadData && (
          <div className="mt-8 bg-green-50 border border-green-200 rounded-lg p-6">
            <div className="flex items-center">
              <Shield className="h-8 w-8 text-green-500" />
              <div className="ml-4">
                <h3 className="text-lg font-medium text-green-800">Certificate Issued Successfully!</h3>
                <p className="text-sm text-green-600">
                  {warning || 'Bundle download started. Keep your private key in a safe place.'}
                </p>
              </div>
            </div>
            <div className="mt-4">
              <button
                onClick={handleDownload}
                className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md text-white bg-green-600 hover:bg-green-700"
              >
                <Download className="h-4 w-4 mr-2" />
                Download Certificate Bundle
              </button>
            </div>
            <p className="mt-2 text-sm text-gray-700">You can download the browser copy again until you leave or refresh this result.</p>
            {downloadData.terminal && <TerminalDownload key={downloadData.terminal.expires_at}
              endpoint={terminalEndpoint} ticket={downloadData.terminal} filename={downloadData.filename} />}
            {downloadData.requestedTerminal && !downloadData.terminal && <p role="status" className="mt-2 text-sm text-gray-700">
              A terminal command is unavailable for this bundle. Save the ZIP using the browser download.
            </p>}
            <div className="mt-4 p-4 bg-green-100 rounded-md">
              <h4 className="text-sm font-medium text-green-800 mb-2">Installation Instructions:</h4>
              <ul className="text-sm text-green-700 space-y-1">
                <li>• Extract the downloaded ZIP file</li>
                <li>• Use <code className="bg-green-200 px-1 rounded">fullchain.pem</code> as your certificate</li>
                <li>{downloadData.format === 'pfx'
                  ? 'Import cert.p12 with the password you entered.'
                  : 'Store privkey.pem securely. This is your copy of the private key.'}</li>
                <li>• See README.txt for detailed installation instructions</li>
              </ul>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
