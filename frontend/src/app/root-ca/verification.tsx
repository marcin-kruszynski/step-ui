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
    <div className="bg-white rounded-lg shadow">
      <div className="px-6 py-4 border-b border-gray-200">
        <h2 className="text-lg font-medium text-gray-900">Verification</h2>
      </div>
      <div className="p-6">
        <div className="bg-gray-50 rounded-md p-4">
          <h3 className="text-sm font-medium text-gray-900 mb-3">Test Certificate Trust</h3>

          <label htmlFor="tls_test_host" className="block text-sm font-medium text-gray-700">
            TLS Host to Test
          </label>
          <input
            id="tls_test_host"
            type="text"
            value={testHost}
            onChange={(event) => setTestHost(event.target.value)}
            placeholder="service.example.com"
            className="mt-1 block w-full bg-white border-2 border-gray-400 rounded-md shadow-sm focus:ring-blue-500 focus:border-blue-500 sm:text-sm"
          />
          <p className="mt-1 text-sm text-gray-500">
            Enter a hostname serving HTTPS on port 443 with a certificate issued by this CA. The command below updates automatically.
          </p>

          <div className="mt-5">
            <h4 className="text-sm font-medium text-gray-900">Live TLS Endpoint</h4>
            <p className="mt-1 text-sm text-gray-500">
              Shows the certificate chain presented by the server. Trust verification also depends on whether your local OpenSSL trusts the issuing root CA.
            </p>
            <pre className="mt-2 text-sm text-gray-800 whitespace-pre-wrap break-all">
              {endpointCommand}
            </pre>
            <button
              onClick={() => copyToClipboard(endpointCommand)}
              className="mt-2 inline-flex items-center px-3 py-1 border border-transparent text-sm font-medium rounded text-blue-700 bg-blue-100 hover:bg-blue-200"
            >
              <Copy className="h-4 w-4 mr-1" />
              Copy Command
            </button>
          </div>

          <div className="mt-6">
            <h4 className="text-sm font-medium text-gray-900">Downloaded PEM Bundle</h4>
            <p className="mt-1 text-sm text-gray-500">
              Run these commands from the directory containing the extracted certificate bundle and roots.pem.
            </p>
            <pre className="mt-2 text-sm text-gray-800 whitespace-pre-wrap break-all">
              {bundleCommands}
            </pre>
            <button
              onClick={() => copyToClipboard(bundleCommands)}
              className="mt-2 inline-flex items-center px-3 py-1 border border-transparent text-sm font-medium rounded text-blue-700 bg-blue-100 hover:bg-blue-200"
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
