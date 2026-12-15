import { createHmac } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { env } from 'node:process'
import { NextResponse, type NextRequest } from 'next/server.js'

export const dynamic = 'force-dynamic'

async function apiToken() {
  if (env.API_AUTH_TOKEN) return env.API_AUTH_TOKEN
  if (!env.API_AUTH_TOKEN_FILE) return env['NEXT_PUBLIC_API_AUTH_TOKEN']

  // Match Go's byte handling, including for non-UTF-8 signing keys.
  const data = await readFile(env.API_AUTH_TOKEN_FILE)
  let end = data.length
  while (end && (data[end - 1] === 13 || data[end - 1] === 10)) end--
  if (!end) throw new Error('Empty API token file')
  return data.subarray(0, end)
}

export async function GET(request: NextRequest) {
  const localDefault = env.NODE_ENV === 'development' ? 'http://localhost:8080' : '/'
  const apiUrl = env.API_URL || env.NEXT_PUBLIC_API_URL || localDefault
  const headers = { 'Cache-Control': 'private, no-store' }
  let secret
  try {
    secret = await apiToken()
  } catch {
    console.error('API_AUTH_TOKEN_FILE is unreadable or empty')
    return NextResponse.json({ error: 'API configuration unavailable' }, { status: 500, headers })
  }
  if (!secret) return NextResponse.json({ apiUrl }, { headers })

  // Only short-lived, audience-bound credentials leave the frontend server.
  // Referer supplies the browser origin on older split-host deployments.
  const referer = request.headers.get('referer')
  const site = new URL(env.STEP_UI_ORIGIN || env.CORS_ALLOWED_ORIGIN || referer || request.nextUrl.origin)
  const bind = env.STEP_UI_PUBLISHED_HTTPS
  if (bind && !env.STEP_UI_ORIGIN_EXPLICIT) {
    site.port = bind.slice(bind.lastIndexOf(':') + 1)
  }
  const origin = site.origin
  const expiresAt = Math.floor(Date.now() / 1000) + 300
  const signature = createHmac('sha256', secret)
    .update('step-ui/browser/v1\n' + origin + '\n' + expiresAt).digest('hex')
  return NextResponse.json({ apiUrl, expiresAt, browserTicket: ['ui1', expiresAt, signature].join('.') }, { headers })
}
