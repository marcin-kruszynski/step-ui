'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { Shield, FileText, List, Settings, LayoutDashboard, Bell, Archive, History, Fingerprint, LogOut, Menu, X } from 'lucide-react'
import ThemeToggle from '@/components/ThemeToggle'
import Brand from '@/components/Brand'
import { canAccessPage } from '@/lib/page-access'
import { useAuth } from '@/contexts/AuthContext'
import { useNavigationGuardMessage } from '@/lib/navigation-guard'
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'

const groups = [
  { name: 'Workspace', items: [
    { name: 'Dashboard', href: '/', icon: LayoutDashboard },
    { name: 'Inventory', href: '/inventory', icon: List },
    { name: 'Archive', href: '/archive', icon: Archive },
    { name: 'Alerts', href: '/alerts', icon: Bell },
  ] },
  { name: 'Certificate authority', items: [
    { name: 'Issue Certificate', href: '/issue', icon: Shield },
    { name: 'Sign CSR', href: '/sign-csr', icon: FileText },
    { name: 'Root CA', href: '/root-ca', icon: Fingerprint },
  ] },
  { name: 'Administration', items: [
    { name: 'Audit Log', href: '/audit', icon: History },
    { name: 'Settings', href: '/settings', icon: Settings },
  ] },
]
const MenuContext = createContext<(() => void) | null>(null)

function MenuButton() {
  const openMenu = useContext(MenuContext)
  return <button type="button" className="menu-toggle icon-button" aria-label="Open navigation"
    aria-haspopup="dialog" aria-controls="navigation-drawer" onClick={() => openMenu?.()}>
    <Menu size={20} />
  </button>
}

export function PageTitle({ children }: { children: ReactNode }) {
  return <div className="title-row"><MenuButton /><h1 className="page-title">{children}</h1></div>
}

export default function Navigation({ children }: { children: ReactNode }) {
  const pathname = usePathname()
  const { admin, logout } = useAuth()
  const message = useNavigationGuardMessage()
  const [signingOut, setSigningOut] = useState(false)
  const [logoutError, setLogoutError] = useState(false)

  const drawer = useRef<HTMLDialogElement>(null)
  const closeMenu = () => drawer.current?.close()

  useEffect(() => {
    const wide = matchMedia('(min-width: 1024px)')
    const onResize = () => { if (wide.matches) closeMenu() }
    wide.addEventListener('change', onResize)
    return () => wide.removeEventListener('change', onResize)
  }, [])

  useEffect(() => { closeMenu() }, [pathname])

  const handleLogout = async () => {
    if (signingOut || (message && !window.confirm(message))) return

    setSigningOut(true)
    setLogoutError(false)

    try {
      await logout()
    } catch {
      setLogoutError(true)
    } finally {
      setSigningOut(false)
    }
  }

  const menu = <>
    <div className="sidebar-heading">
      <Link href="/" onClick={closeMenu}><Brand /></Link>
      <button type="button" className="drawer-close icon-button" onClick={closeMenu} aria-label="Close navigation"><X size={20} /></button>
    </div>
    <nav aria-label="Primary">
      {groups.map(group => <div className="nav-group" key={group.name}>
        <div className="nav-label">{group.name}</div>
        {group.items.filter(item => canAccessPage(item.href, admin?.role)).map(item =>
          <Link key={item.href} href={item.href} aria-current={pathname === item.href ? 'page' : undefined}
            onClick={closeMenu}><item.icon size={18} />{item.name}</Link>)}
      </div>)}
    </nav>
    <div className="sidebar-account">
      {admin && <div className="identity" title={admin.username}>
        <b>{admin.username}</b><span>{admin.role}</span>
      </div>}
      <ThemeToggle />
      <button type="button" className="icon-button" disabled={signingOut} onClick={handleLogout}
        aria-label="Sign out" title="Sign out"><LogOut size={18} /></button>
      {logoutError && <span role="alert" className="logout-error">Sign out failed</span>}
    </div>
  </>

  return <MenuContext.Provider value={() => drawer.current?.showModal()}>
    <a className="skip-link" href="#content">Skip to content</a>
    <aside className="sidebar">{menu}</aside>
    <dialog ref={drawer} id="navigation-drawer" className="navigation-drawer" aria-label="Navigation"
      onClick={event => {
        if (event.target === event.currentTarget) closeMenu()
      }}>
      <div className="drawer-content">{menu}</div>
    </dialog>
    <div className="menu-fallback"><MenuButton /></div>
    {children}
  </MenuContext.Provider>
}
