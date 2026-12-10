'use client'

import { createContext, useContext, useEffect, useState } from 'react'

// Pages register one message for pending downloads or unsaved settings.
interface NavigationGuardContextValue {
  message: string | null
  setMessage: (message: string | null) => void
}

const NavigationGuardContext = createContext<NavigationGuardContextValue | null>(null)

export function NavigationGuardProvider({ children }: { children: React.ReactNode }) {
  const [message, setMessage] = useState<string | null>(null)
  useEffect(() => {
    if (!message) return
    const beforeUnload = (event: BeforeUnloadEvent) => { event.preventDefault(); event.returnValue = '' }
    const beforeLink = (event: MouseEvent) => {
      const link = event.target instanceof Element ? event.target.closest('a') : null
      if (!link || link.hasAttribute('download') || link.target === '_blank' || event.button !== 0 ||
          event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || link.href === location.href) return
      if (link.hash && link.origin === location.origin && link.pathname === location.pathname &&
          link.search === location.search) return
      if (!window.confirm(message)) { event.preventDefault(); event.stopPropagation() }
    }
    window.addEventListener('beforeunload', beforeUnload)
    document.addEventListener('click', beforeLink, true)
    return () => {
      window.removeEventListener('beforeunload', beforeUnload)
      document.removeEventListener('click', beforeLink, true)
    }
  }, [message])
  return (
    <NavigationGuardContext.Provider value={{ message, setMessage }}>
      {children}
    </NavigationGuardContext.Provider>
  )
}

function useNavigationGuardContext() {
  const ctx = useContext(NavigationGuardContext)
  if (!ctx) {
    throw new Error('useNavigationGuardContext must be used within a NavigationGuardProvider')
  }
  return ctx
}

export function useNavigationGuardMessage() {
  return useNavigationGuardContext().message
}

export function useRegisterNavigationGuard(message: string | null) {
  const { setMessage } = useNavigationGuardContext()

  useEffect(() => {
    setMessage(message)
    return () => setMessage(null)
  }, [message, setMessage])
}
