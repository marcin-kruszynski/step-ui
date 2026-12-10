'use client'

import { PageTitle } from '@/app/navigation'

import { useEffect, useState } from 'react'
import { Download } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { certificateApi } from '@/lib/api'
import { copyToClipboard } from '@/lib/copy-to-clipboard'
import TrustCommands from './trust-commands'
import Verification from './verification'

export default function RootCA() {
  const [origin, setOrigin] = useState('')
  const [fingerprint, setFingerprint] = useState<string | null>(null)
  useEffect(() => {
    setOrigin(window.location.origin)
    certificateApi.getCASettings()
      .then(settings => setFingerprint(settings.root_fingerprint || ''))
      .catch(() => setFingerprint(''))
  }, [])

  const localOnly = origin && /^(localhost\.?|.*\.localhost\.?|127\.[\d.]+|\[::1\]|0\.0\.0\.0)$/i.test(new URL(origin).hostname)
  const certificateURL = origin + '/root.cer'

  return (
    <div className="page-shell w-full max-w-4xl space-y-3">
      <section className="overflow-hidden panel">
        <div className="grid items-center gap-3 p-4 sm:grid-cols-[minmax(0,1fr)_auto]">
          <div>
            <PageTitle>Root CA certificate</PageTitle>
            <p className="mt-1 text-sm text-body">Install this root on your device to trust certificates issued by this CA.</p>
            <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
              <a href="/root.cer" className="inline-flex items-center gap-2 rounded-md bg-action px-4 py-2.5 text-sm font-medium text-white hover:bg-action-hover">
                <Download aria-hidden="true" className="h-4 w-4" />Download certificate (.cer)
              </a>
              <a className="text-sm text-brand underline" href="/roots.pem" download>Download PEM bundle</a>
            </div>
            <div className="mt-3 border-t border-line pt-2">
              <h2 className="text-sm font-semibold">SHA-256 fingerprint</h2>
              <p className="my-1 break-all font-mono text-sm">{fingerprint === null ? 'Loading…' : fingerprint || 'Unavailable'}</p>
              <p className="text-sm text-body">Before installing, compare the fingerprint with the one from your CA administrator.</p>
            </div>
          </div>
          <div className="text-center sm:w-48">
            {localOnly ? <p className="rounded-md bg-canvas p-4 text-sm text-body">To scan from a phone, open this panel using its network address instead of localhost.</p> :
              <figure>
                {origin && <QRCodeSVG value={certificateURL} size={176} level="M" marginSize={4}
                  role="img" title="Direct root certificate download" className="mx-auto rounded-md border border-line" />}
                <figcaption className="mt-2 text-sm font-medium">Scan with iPhone or Android</figcaption>
              </figure>}
          </div>
        </div>
      </section>

      <section className="panel p-4">
        <h2 className="text-lg font-medium">Install on a phone or tablet</h2>
        <div className="mt-2 grid gap-3 sm:grid-cols-2">
          <div><h3 className="font-medium">iPhone or iPad</h3>
            <ol className="mt-2 list-decimal space-y-2 pl-5 text-sm text-body">
              <li>Open the certificate link in Safari and allow the profile download.</li>
              <li>In Settings, tap <strong>Profile Downloaded</strong> and install the certificate.</li>
              <li>Under General → About → Certificate Trust Settings, enable full trust for this root.</li>
            </ol>
          </div>
          <div><h3 className="font-medium">Android</h3>
            <ol className="mt-2 list-decimal space-y-2 pl-5 text-sm text-body">
              <li>Save the certificate to Downloads.</li>
              <li>Open Settings and search for <strong>Install a certificate</strong>.</li>
              <li>Choose <strong>CA certificate</strong>, select root.cer and confirm.</li>
            </ol>
          </div>
        </div>
      </section>

      <section className="panel p-4">
        <h2 className="text-lg font-medium">Install on a computer</h2>
        <p className="mb-3 mt-1 text-sm text-body">Choose your operating system for commands that check the fingerprint before installation.</p>
        {fingerprint === null ? <p role="status">Loading commands…</p> :
          <TrustCommands url={origin + '/roots.pem'} fingerprint={fingerprint} onCopy={copyToClipboard} />}
      </section>

      <Verification />
    </div>
  )
}
