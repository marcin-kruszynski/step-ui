import { env } from 'node:process'
import { version as nextVersion } from 'next/package.json'

export const dynamic = 'force-dynamic'

export function GET() {
  return Response.json({
    version: env.APP_VERSION || env.NEXT_PUBLIC_APP_VERSION || 'unknown',
    commit: env.GIT_SHA || 'unknown',
    build_date: env.BUILD_DATE || 'unknown',
    node_version: process.version,
    next_version: nextVersion,
  }, { headers: { 'Cache-Control': 'no-store' } })
}
