'use client'

import { useLayoutEffect, useRef, useSyncExternalStore } from 'react'
import type { AdminUser } from '@/lib/auth'

// Keep a 412 across Inventory and Archive remounts, but never carry it to a fresh auth/me object.
const rejectedAccounts = new WeakSet<AdminUser>()
const accountListeners = new Set<() => void>()

function subscribeToRejections(listener: () => void) {
  accountListeners.add(listener)
  return () => { accountListeners.delete(listener) }
}

export function rejectInventoryAccount(admin: AdminUser) {
  rejectedAccounts.add(admin)
  accountListeners.forEach(notify => notify())
}

export function useInventoryAccount(admin: AdminUser | null) {
  const staleAccount = useSyncExternalStore(subscribeToRejections,
    () => !!admin && rejectedAccounts.has(admin), () => false)
  const accountWarning = useRef<HTMLParagraphElement>(null)
  useLayoutEffect(() => {
    // A focused row action disappears on 412. Leave surviving controls alone.
    if (staleAccount && document.activeElement === document.body) accountWarning.current?.focus()
  }, [staleAccount])
  return { staleAccount, accountWarning }
}
