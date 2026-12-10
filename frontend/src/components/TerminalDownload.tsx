'use client'

import { useEffect, useState } from 'react'
import { toast } from 'react-hot-toast'
import { shellQuote } from '@/lib/shell-quote'

export interface TerminalTicket {
  token: string
  expires_at: string
}

type Platform = 'Linux' | 'macOS' | 'Windows (PowerShell)'

export default function TerminalDownload({ endpoint, ticket, filename }: {
  endpoint: string
  ticket: TerminalTicket
  filename: string
}) {
  const [platform, setPlatform] = useState<Platform>('Linux')
  const expiry = Date.parse(ticket.expires_at)
  const [expired, setExpired] = useState(() => Date.now() >= expiry)
  useEffect(() => {
    const timeout = window.setTimeout(() => setExpired(true), Math.max(0, expiry - Date.now()))
    return () => window.clearTimeout(timeout)
  }, [expiry])

  const windows = platform === 'Windows (PowerShell)'
  const quote = (value: string) => shellQuote(value, windows)
  const stem = filename.replace(/-cert-bundle\.zip$/, '').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 100)
  const output = quote('step-ui-' + stem + '.zip')
  const curl = windows ? 'curl.exe' : 'curl'
  const args = `--fail --silent --show-error --proto '=https' --no-clobber --remove-on-error --header ${quote('Authorization: Bearer ' + ticket.token)} --output ${output} ${quote(endpoint)}`
  const command = windows ? `${curl} ${args}` : `(umask 077 && ${curl} ${args})`

  return <section className="mt-5 border-t border-green-200 pt-4">
    <h4 className="font-medium text-gray-900">Download from a terminal</h4>
    {expired ? <p role="status" className="mt-2 text-sm text-gray-700">
      This command has expired. You can still download the bundle in this browser.
    </p> : <>
      <p className="mt-1 text-sm text-gray-700">One download, valid until <time dateTime={ticket.expires_at}>{new Date(expiry).toLocaleTimeString()}</time> (your local time).
        Anyone with the command can claim the bundle. The first request consumes it, even if interrupted.</p>
      <label className="mt-3 block text-sm font-medium" htmlFor="terminal-platform">Target operating system</label>
      <select id="terminal-platform" value={platform} onChange={event => setPlatform(event.target.value as Platform)} className="mt-1 rounded border-gray-300">
        {(['Linux', 'Windows (PowerShell)', 'macOS'] as const).map(name => <option key={name}>{name}</option>)}
      </select>
      <label htmlFor="terminal-command" className="mt-3 block text-sm font-medium">Run on the target machine</label>
      <textarea id="terminal-command" readOnly rows={3} value={command} spellCheck={false} onFocus={event => event.target.select()} className="mt-1 w-full rounded border-gray-300 p-2 font-mono text-sm" />
      <button type="button" className="mt-2 rounded bg-green-700 px-3 py-2 text-sm font-medium text-white" onClick={async () => {
        try {
          await navigator.clipboard.writeText(command)
          toast.success('Command copied')
        } catch {
          document.getElementById('terminal-command')?.focus()
          toast.error('Copy the selected command using your keyboard.')
        }
      }}>Copy command</button>
      <p className="mt-2 text-sm text-gray-600">Use curl 7.83 or later. The target must trust the UI certificate. Treat the command and its shell history entry like a password.</p>
    </>}
  </section>
}
