import type { Role } from './api'

const viewerPages = ['/', '/inventory', '/archive', '/alerts', '/settings', '/root-ca']

// Next supplies a pathname, without the query. Use the same identity for
// session isolation and authorization even with a legacy document URL.
export function panelPath(path: string) {
  try {
    return decodeURIComponent(path).replace(/\/+$/, '').replace(/\.html$/, '') || '/'
  } catch {
    return null
  }
}

export function canAccessPage(path: string, role?: Role) {
  const page = panelPath(path)
  return page !== null && (role === 'admin' || (role === 'viewer' && viewerPages.includes(page)))
}
