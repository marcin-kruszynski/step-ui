export const dynamic = 'force-dynamic'

// HTTP deployments publish the frontend separately. In HTTPS mode Caddy
// sends this same path directly to the backend on its private network.
export async function GET() {
  const origin = process.env.INTERNAL_BACKEND_URL || 'http://localhost:8080'
  try {
    const response = await fetch(new URL('/roots.pem', origin), {
      cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(22000),
    })
    if (response.ok) return new Response(response.body, { headers: {
      'Content-Type': 'application/x-pem-file',
      'Content-Disposition': 'attachment; filename="roots.pem"',
      'Cache-Control': 'no-store',
    } })
  } catch { /* Report the same upstream error for connection and HTTP failures. */ }
  return new Response('Could not retrieve verified roots from the configured Step CA.', { status: 502 })
}
