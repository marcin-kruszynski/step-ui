import { downloadRoot } from '@/lib/download-root'

export const dynamic = 'force-dynamic'

export function GET() {
  return downloadRoot('roots.pem')
}
