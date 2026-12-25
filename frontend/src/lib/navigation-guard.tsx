'use client'

import { createContext, useContext, useLayoutEffect, useRef, useState } from 'react'
import { guardHistory, trackHistory } from './guard-history'

// Pages register one message for pending downloads or unsaved settings.
interface NavigationGuardContextValue {
  message: string | null
  setMessage: (message: string | null) => void
}

const NavigationGuardContext = createContext<NavigationGuardContextValue | null>(null)

export function NavigationGuardProvider({ children }: { children: React.ReactNode }) {
  const [message, setMessage] = useState<string | null>(null)
  const prompt = useRef<HTMLDialogElement>(null)
  const traversal = useRef<((event: PopStateEvent) => void) | null>(null)
  useLayoutEffect(() => trackHistory(traversal), [])
  useLayoutEffect(() => {
    const dialog = prompt.current
    if (!message || !dialog) return
    let leaving = false
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (leaving) { leaving = false; return }
      event.preventDefault()
      event.returnValue = ''
    }
    const leave = (href: string, replace: boolean) => {
      // The user already agreed. Avoid a second native unload prompt.
      leaving = true
      if (replace) location.replace(href)
      else location.assign(href)
    }
    const stopHistory = guardHistory(dialog, (href, mode) => {
      try {
        leave(href, true)
      } finally {
        // Legacy browsers cannot signal cancellation. Never let a failed
        // direct replacement suppress a later unload warning.
        if (mode === 'direct') leaving = false
      }
    }, traversal)
    const beforeLink = (event: MouseEvent) => {
      const link = event.target instanceof Element ? event.target.closest('a') : null
      if (!link || link.hasAttribute('download') || link.target === '_blank' || event.button !== 0 ||
          event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || link.href === location.href) return
      if (link.hash && link.origin === location.origin && link.pathname === location.pathname &&
          link.search === location.search) return
      event.preventDefault()
      event.stopPropagation()
      if (window.confirm(message)) leave(link.href, false)
    }
    window.addEventListener('beforeunload', beforeUnload)
    document.addEventListener('click', beforeLink, true)
    return () => {
      stopHistory()
      dialog.close()
      window.removeEventListener('beforeunload', beforeUnload)
      document.removeEventListener('click', beforeLink, true)
    }
  }, [message])
  return (
    <NavigationGuardContext.Provider value={{ message, setMessage }}>
      {children}
      {message && <dialog ref={prompt} className="modal" aria-labelledby="leave-title" aria-describedby="leave-description">
        <h2 id="leave-title" className="font-semibold">Leave this page?</h2>
        <p id="leave-description" className="my-3 break-words">{message}</p>
        <form method="dialog" className="flex flex-wrap gap-3">
          <button value="stay" className="record-action bg-action text-white">Stay on page</button>
          <button value="leave" className="record-action border border-control">Leave page</button>
        </form>
      </dialog>}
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

  useLayoutEffect(() => {
    setMessage(message)
    return () => setMessage(null)
  }, [message, setMessage])
}
