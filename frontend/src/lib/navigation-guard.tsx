'use client'

import { createContext, useContext, useEffect, useRef, useState } from 'react'

// Pages register one message for pending downloads or unsaved settings.
interface NavigationGuardContextValue {
  message: string | null
  setMessage: (message: string | null) => void
}

const NavigationGuardContext = createContext<NavigationGuardContextValue | null>(null)

export function NavigationGuardProvider({ children }: { children: React.ReactNode }) {
  const [message, setMessage] = useState<string | null>(null)
  const prompt = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = prompt.current
    if (!message || !dialog) return
    const original = new URL(location.href)
    const state = history.state
    const navigation = (window as Window & { navigation?: EventTarget & { currentEntry?: { index: number } } }).navigation
    const index = navigation?.currentEntry?.index
    let leaving = false
    let restoring = false
    let traverse = 0
    let approved = false
    const ask = () => {
      if (!dialog.open) {
        dialog.returnValue = 'stay'
        dialog.showModal()
      }
    }
    const decide = () => {
      if (dialog.returnValue === 'leave') {
        approved = true
        history.go(traverse)
      }
    }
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
    // Stop a cancellable same-document traversal before the router sees
    // the destination or starts loading a different build's route data.
    const onNavigate = (event: Event) => {
      const { navigationType, destination } = event as Event & {
        navigationType: string
        destination: { sameDocument: boolean, url: string, index: number }
      }
      if (approved || restoring || !event.cancelable || navigationType !== 'traverse' ||
          !destination.sameDocument || index === undefined || destination.index < 0) return
      const target = new URL(destination.url)
      if (target.pathname === original.pathname && target.search === original.search) return
      event.preventDefault()
      traverse = destination.index - index
      ask()
    }
    const onHistory = (event: PopStateEvent) => {
      if (approved) {
        event.stopImmediatePropagation()
        leave(location.href, true)
        return
      }
      if (restoring && location.href === original.href) {
        restoring = false
        event.stopImmediatePropagation()
        ask()
        return
      }
      if (location.pathname === original.pathname && location.search === original.search) return
      // Stop Next's bubble listener before it can unmount the open result.
      event.stopImmediatePropagation()
      // Browsers can suppress confirm() during a traversal. Restore the
      // guarded entry first, then ask in a modal owned by this document.
      const current = navigation?.currentEntry?.index
      if (index !== undefined && current !== undefined && current !== index) {
        restoring = true
        traverse = current - index
        history.go(-traverse)
      } else {
        // Older browsers cannot report the traversal direction.
        History.prototype.pushState.call(history, state, '', original.href)
        traverse = -1
        ask()
      }
    }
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
    navigation?.addEventListener('navigate', onNavigate, true)
    dialog.addEventListener('close', decide)
    window.addEventListener('popstate', onHistory, true)
    window.addEventListener('beforeunload', beforeUnload)
    document.addEventListener('click', beforeLink, true)
    return () => {
      navigation?.removeEventListener('navigate', onNavigate, true)
      dialog.removeEventListener('close', decide)
      dialog.close()
      window.removeEventListener('popstate', onHistory, true)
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

  useEffect(() => {
    setMessage(message)
    return () => setMessage(null)
  }, [message, setMessage])
}
