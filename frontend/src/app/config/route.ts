import { createHmac } from 'node:crypto'
import { env } from 'node:process'
import { NextResponse, type NextRequest } from 'next/server'

export const dynamic = 'force-dynamic'

export function GET(request: NextRequest) {
  const localDefault = env.NODE_ENV === 'development' ? 'http://localhost:8080' : '/'
  const apiUrl = env.API_URL || env.NEXT_PUBLIC_API_URL || localDefault
  const headers = { 'Cache-Control': 'private, no-store' }
  const secret = env.API_AUTH_TOKEN || env['NEXT_PUBLIC_API_AUTH_TOKEN']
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
