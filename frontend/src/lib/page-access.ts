import type { Role } from './api'

const adminPages = ['/issue', '/sign-csr', '/audit', '/inventory/operations']

// Keep direct navigation and both menus in sync. The API enforces the role.
export function canAccessPage(path: string, role?: Role) {
  return role === 'admin' || (role === 'viewer' && !adminPages.includes(path.replace(/\/+$/, '')))
}
