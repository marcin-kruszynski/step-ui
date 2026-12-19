import { env } from 'node:process'
import retiredApiTokenError from '../../retired-api-token.js'

export const dynamic = 'force-dynamic'

export function GET() {
  const headers = { 'Cache-Control': 'private, no-store' }
  const error = retiredApiTokenError()
  if (error) {
    console.error(error)
    return Response.json({ error: 'API configuration unavailable' }, { status: 500, headers })
  }

  const localDefault = env.NODE_ENV === 'development' ? 'http://localhost:8080' : '/'
  const apiUrl = env.API_URL || env.NEXT_PUBLIC_API_URL || localDefault
  return Response.json({ apiUrl }, { headers })
}
