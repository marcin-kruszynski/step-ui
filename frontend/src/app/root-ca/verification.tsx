import { useState } from 'react'
import { Copy } from 'lucide-react'
import { copyToClipboard } from '@/lib/copy-to-clipboard'
import { shellQuote } from '@/lib/shell-quote'

export default function Verification() {
  const [testHost, setTestHost] = useState('')
  const host = testHost.trim() || 'service.example.com'
  const endpointCommand = `openssl s_client -connect ${shellQuote(host + ':443')} -servername ${shellQuote(host)} -showcerts`
  const bundleCommands = `# Verify the downloaded leaf certificate and intermediate chain
openssl verify -CAfile roots.pem -untrusted chain.pem cert.pem

# Inspect the downloaded leaf certificate
openssl x509 -in cert.pem -text -noout`
  return (
    <div className="panel">
      <div className="px-4 py-2.5 border-b border-line">
        <h2 className="text-base font-semibold text-ink">Verification</h2>
      </div>
      <div className="p-4">
        <div className="bg-canvas rounded-md p-4">
          <h3 className="text-sm font-medium text-ink mb-3">Test Certificate Trust</h3>

          <label htmlFor="tls_test_host" className="block text-sm font-medium text-body">
            TLS Host to Test
          </label>
          <input
            id="tls_test_host"
            type="text"
            value={testHost}
            onChange={(event) => setTestHost(event.target.value)}
            placeholder="service.example.com"
            className="mt-1 block w-full bg-surface border-2 border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
          />
          <p className="mt-1 text-sm text-subtle">
            Enter a hostname serving HTTPS on port 443 with a certificate issued by this CA. The command below updates automatically.
          </p>

          <div className="mt-5">
            <h4 className="text-sm font-medium text-ink">Live TLS Endpoint</h4>
            <p className="mt-1 text-sm text-subtle">
              Shows the certificate chain presented by the server. Trust verification also depends on whether your local OpenSSL trusts the issuing root CA.
            </p>
            <pre className="mt-2 text-sm text-ink whitespace-pre-wrap break-all">
              {endpointCommand}
            </pre>
            <button
              onClick={() => copyToClipboard(endpointCommand)}
              className="mt-2 inline-flex items-center px-3 py-1 border border-transparent text-sm font-medium rounded text-brand bg-tint hover:bg-tint"
            >
              <Copy className="h-4 w-4 mr-1" />
              Copy Command
            </button>
          </div>

          <div className="mt-6">
            <h4 className="text-sm font-medium text-ink">Downloaded PEM Bundle</h4>
            <p className="mt-1 text-sm text-subtle">
              Run these commands from the directory containing the extracted certificate bundle and roots.pem.
            </p>
            <pre className="mt-2 text-sm text-ink whitespace-pre-wrap break-all">
              {bundleCommands}
            </pre>
            <button
              onClick={() => copyToClipboard(bundleCommands)}
              className="mt-2 inline-flex items-center px-3 py-1 border border-transparent text-sm font-medium rounded text-brand bg-tint hover:bg-tint"
            >
              <Copy className="h-4 w-4 mr-1" />
              Copy Commands
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
