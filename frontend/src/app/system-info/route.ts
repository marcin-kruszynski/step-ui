import { readFileSync } from 'node:fs'
import { env } from 'node:process'
import { version as nextVersion } from 'next/package.json'

export const dynamic = 'force-dynamic'

function baked(field: string) {
  try { return readFileSync('/app/build-info/' + field, 'utf8').trim() } catch { return 'development' }
}

export function GET() {
  return Response.json({
    version: env.APP_VERSION || env.NEXT_PUBLIC_APP_VERSION || baked('version'),
    commit: env.GIT_SHA || baked('commit'),
    build_date: env.BUILD_DATE || baked('build_date'),
    node_version: process.version,
    next_version: nextVersion,
  }, { headers: { 'Cache-Control': 'no-store' } })
}
