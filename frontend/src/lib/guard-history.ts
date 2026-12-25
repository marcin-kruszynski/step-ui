type HistorySlot = { current: ((event: PopStateEvent) => void) | null }
type Entry = { index: number, href: string, key?: string }
type HistoryNavigation = EventTarget & {
  currentEntry?: { index: number, key: string }
  traverseTo: (key: string, options: { info: object }) => { committed: Promise<unknown>, finished: Promise<unknown> }
}

function navigationAPI() {
  const { navigation } = window as Window & { navigation?: HistoryNavigation }
  return navigation?.currentEntry ? navigation : undefined
}

// Start before the router installs its history hooks, even when no form is dirty.
// Next replaces its own state, so preserve our position on every replacement.
export function trackHistory(slot: HistorySlot) {
  if (navigationAPI()) {
    const capture = (event: PopStateEvent) => slot.current?.(event)
    window.addEventListener('popstate', capture, { capture: true })
    return () => window.removeEventListener('popstate', capture, { capture: true })
  }
  const push = history.pushState
  const replace = history.replaceState
  let index = 0
  let state = { ...history.state, stepUIIndex: index }
  replace.call(history, state, '')
  const changed = () => {
    state = history.state
    window.dispatchEvent(new Event('step-ui-history-write'))
  }
  history.pushState = (data, title, url) => {
    push.call(history, { ...data, stepUIIndex: index + 1 }, title, url)
    index++
    changed()
  }
  history.replaceState = (data, title, url) => {
    replace.call(history, { ...data, stepUIIndex: index }, title, url)
    changed()
  }
  const update = (event: PopStateEvent) => {
    if (Number.isInteger(history.state?.stepUIIndex)) {
      index = history.state.stepUIIndex
      state = history.state
    } else {
      // A native fragment navigation creates an entry without router state.
      index++
      replace.call(history, { ...state, stepUIIndex: index }, '')
      state = history.state
    }
    // Keep this capture position for the provider's entire lifetime. A
    // listener installed only after issuance may run after the router.
    slot.current?.(event)
  }
  window.addEventListener('popstate', update, { capture: true })
  return () => {
    window.removeEventListener('popstate', update, { capture: true })
    history.pushState = push
    history.replaceState = replace
  }
}

// Only a navigation started inside leave() can suppress its own unload
// warning. A delayed beforeunload belongs to the observed navigation until
// it is aborted or superseded. No traversal consumes a previous decision.
export function guardUnload() {
  const navigation = navigationAPI()
  let starting: string | undefined
  let active: AbortSignal | undefined
  const onNavigate = (event: Event) => {
    const { destination, signal, navigationType } = event as Event & {
      destination: { url: string, sameDocument: boolean }
      signal: AbortSignal
      navigationType: string
    }
    active = starting === destination.url && !destination.sameDocument &&
      (navigationType === 'replace' || navigationType === 'push') ? signal : undefined
    starting = undefined
  }
  const beforeUnload = (event: BeforeUnloadEvent) => {
    const confirmed = starting !== undefined || (active && !active.aborted)
    starting = undefined
    active = undefined
    if (confirmed) return
    event.preventDefault()
    event.returnValue = ''
  }
  navigation?.addEventListener('navigate', onNavigate, { capture: true })
  window.addEventListener('beforeunload', beforeUnload)
  return {
    leave(href: string, replace: boolean) {
      active = undefined
      starting = href
      try {
        if (replace) location.replace(href)
        else location.assign(href)
      } finally {
        starting = undefined
      }
    },
    dispose() {
      navigation?.removeEventListener('navigate', onNavigate, { capture: true })
      window.removeEventListener('beforeunload', beforeUnload)
    },
  }
}

export function guardHistory(dialog: HTMLDialogElement, slot: HistorySlot) {
  const navigation = navigationAPI()
  const current = (): Entry => ({
    href: location.href,
    index: navigation?.currentEntry?.index ?? history.state?.stepUIIndex,
    key: navigation?.currentEntry?.key,
  })
  let original = current()
  let target: Entry | undefined
  let atTarget = false
  let restoring = false
  let request: Entry | undefined
  let traversal: { entry: Entry, signal: AbortSignal } | undefined
  let replay: PopStateEvent | undefined
  const matches = (a: Entry, b: Entry) => a.index === b.index && a.href === b.href && a.key === b.key
  const samePage = (entry: Entry) => {
    const from = new URL(original.href)
    const to = new URL(entry.href)
    return from.origin === to.origin && from.pathname === to.pathname && from.search === to.search
  }
  const onWrite = () => {
    const next = current()
    if (samePage(next) && !matches(original, next)) {
      original = next
      target = undefined
    }
  }
  const ask = () => {
    if (!dialog.open) {
      dialog.returnValue = 'stay'
      dialog.showModal()
    }
  }
  const decide = () => {
    const destination = target
    target = undefined
    if (!destination) return
    if (atTarget) {
      atTarget = false
      if (!matches(destination, current())) return
      if (dialog.returnValue !== 'leave') {
        restoring = true
        history.go(original.index - destination.index)
        return
      }
      // The browser has already moved. Deliver only this exact event to
      // the router, synchronously, without replacing the entry or its state.
      const handoff = new PopStateEvent('popstate', { state: history.state })
      // dispatchEvent's return value reports cancellation, not propagation.
      // Observe this handoff after the router's existing listeners.
      let delivered = false
      const observe = (event: PopStateEvent) => {
        if (event === handoff) delivered = true
      }
      replay = handoff
      window.addEventListener('popstate', observe, { capture: false })
      try {
        window.dispatchEvent(handoff)
      } finally {
        window.removeEventListener('popstate', observe, { capture: false })
        replay = undefined
        if (!delivered && slot.current === onHistory && matches(destination, current())) {
          restoring = true
          history.go(original.index - destination.index)
        }
      }
      return
    }
    if (dialog.returnValue !== 'leave' || !navigation || !destination.key || !matches(original, current())) return
    // A user traversal cannot carry the private info object of this call.
    request = destination
    const result = navigation.traverseTo(destination.key, { info: destination })
    const clear = () => {
      if (request === destination) request = undefined
      if (traversal?.entry === destination) traversal = undefined
    }
    result.committed.catch(clear)
    // A successful traversal may settle before popstate. Its one-shot
    // signal is consumed there, invalidated on abort or superseded by navigate.
    result.finished.catch(clear)
  }
  const onNavigate = (event: Event) => {
    const { navigationType, destination, info, signal } = event as Event & {
      navigationType: string
      info: unknown
      signal: AbortSignal
      destination: { sameDocument: boolean, url: string, index: number, key: string }
    }
    const requested = info === request ? request : undefined
    request = undefined
    traversal = undefined
    if (navigationType !== 'traverse' || !destination.sameDocument || destination.index < 0) return
    const next = { href: destination.url, index: destination.index, key: destination.key }
    if (requested && matches(requested, next)) {
      traversal = { entry: requested, signal }
      return
    }
    if (restoring || atTarget) return
    original = current()
    if (!event.cancelable || !next.key || samePage(next)) return
    event.preventDefault()
    target = next
    ask()
  }
  const onHistory = (event: PopStateEvent) => {
    if (event === replay) return
    const next = current()
    const active = traversal
    traversal = undefined
    if (active && !active.signal.aborted && matches(active.entry, next)) return
    if (restoring && matches(original, next)) {
      restoring = false
      event.stopImmediatePropagation()
      if (target) ask()
      return
    }
    restoring = false
    if (samePage(next)) {
      original = next
      target = undefined
      atTarget = false
      if (dialog.open) dialog.close('stay')
      return
    }
    event.stopImmediatePropagation()
    target = next
    if (navigation && next.key) {
      // Browser-initiated Back may not be cancellable. Restore the form's
      // address before asking, then use the same keyed path on approval.
      restoring = true
      history.go(original.index - next.index)
    } else {
      // Without a keyed replay, prompt at the destination and restore
      // the original position only on Stay.
      atTarget = true
      ask()
    }
  }
  if (!navigation) window.addEventListener('step-ui-history-write', onWrite)
  navigation?.addEventListener('navigate', onNavigate, { capture: true })
  dialog.addEventListener('close', decide)
  slot.current = onHistory
  return () => {
    window.removeEventListener('step-ui-history-write', onWrite)
    navigation?.removeEventListener('navigate', onNavigate, { capture: true })
    dialog.removeEventListener('close', decide)
    if (slot.current === onHistory) slot.current = null
  }
}
