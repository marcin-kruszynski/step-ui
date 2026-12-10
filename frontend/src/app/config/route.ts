import { env } from 'node:process'
import { NextResponse } from 'next/server'

export const dynamic = 'force-dynamic'

export function GET() {
  // Read legacy public variables through the server environment at request time.
  const localDefault = env.NODE_ENV === 'development' ? 'http://localhost:8080' : '/'
  const apiUrl = env.API_URL || env.NEXT_PUBLIC_API_URL || localDefault

  return NextResponse.json({ apiUrl }, { headers: { 'Cache-Control': 'no-store' } })
}
