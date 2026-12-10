import { Copy } from 'lucide-react'
import { shellQuote } from '@/lib/shell-quote'

export default function TrustCommands({ url, fingerprint, onCopy }: {
  url: string
  fingerprint: string
  onCopy: (command: string) => void
}) {
  const pin = fingerprint.replace(/:/g, '').toLowerCase()
  if (!/^[a-f0-9]{64}$/.test(pin)) return <p>Configure a trusted CA fingerprint to enable installation commands.</p>
  // Initial TLS trust may not exist yet. Import only the single certificate
  // whose DER digest matches the independently confirmed fingerprint.
  const verified = [
    `curl --fail --silent --show-error --insecure ${shellQuote(url)} -o roots.pem`,
    'openssl x509 -in roots.pem -out step-ui-root.crt',
    `test "$(openssl x509 -in step-ui-root.crt -outform DER | openssl dgst -sha256 -r | cut -d ' ' -f1)" = '${pin}'`,
  ]
  const unix = (...install: string[]) => [...verified, ...install].join(' &&\n')
  const commands = [
    ['Ubuntu / Debian', unix('sudo install -m 0644 step-ui-root.crt /usr/local/share/ca-certificates/step-ui-root.crt', 'sudo update-ca-certificates')],
    ['Arch Linux', unix('sudo trust anchor --store step-ui-root.crt', 'sudo update-ca-trust extract')],
    ['Fedora', unix('sudo install -m 0644 step-ui-root.crt /etc/pki/ca-trust/source/anchors/step-ui-root.crt', 'sudo update-ca-trust extract')],
    ['macOS', unix('sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain step-ui-root.crt')],
    ['Windows (Administrator PowerShell)', `& {
curl.exe --fail --silent --show-error --insecure ${shellQuote(url, true)} -o roots.pem
if ($LASTEXITCODE -ne 0) { throw "Download failed" }
$root = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path roots.pem).Path)
$hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($root.RawData)).Replace("-", "")
if ($hash -ne "${pin}") { throw "CA fingerprint mismatch" }
[IO.File]::WriteAllBytes((Join-Path $PWD 'step-ui-root.cer'), $root.RawData)
Import-Certificate -FilePath step-ui-root.cer -CertStoreLocation Cert:\\LocalMachine\\Root
}`],
  ]
  return <div className="divide-y divide-gray-200">{commands.map(([name, command]) =>
    <details key={name} className="py-1">
      <summary className="cursor-pointer rounded py-3 font-medium text-gray-900">{name}</summary>
      <div className="mb-3 rounded-md bg-gray-50 p-4">
        <pre className="whitespace-pre-wrap break-all text-sm text-gray-800">{command}</pre>
        <button type="button" onClick={() => onCopy(command)} className="mt-3 inline-flex items-center gap-2 rounded bg-blue-100 px-3 py-2 text-sm text-blue-700 hover:bg-blue-200">
          <Copy aria-hidden="true" className="h-4 w-4" />Copy commands
        </button>
      </div>
    </details>)}</div>
}
