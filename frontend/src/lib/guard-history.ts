type HistorySlot = { current: ((event: PopStateEvent) => void) | null }
type Entry = { index: number, href: string }

function navigationAPI() {
  const { navigation } = window as Window & { navigation?: EventTarget & { currentEntry?: { index: number } } }
  return navigation?.currentEntry ? navigation : undefined
}

// Start before the router installs its history hooks, even when no form is dirty.
// Next replaces its own state, so preserve our position on every replacement.
export function trackHistory(slot: HistorySlot) {
  if (navigationAPI()) return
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
  window.addEventListener('popstate', update, true)
  return () => {
    window.removeEventListener('popstate', update, true)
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
  navigation?.addEventListener('navigate', onNavigate, true)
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
      navigation?.removeEventListener('navigate', onNavigate, true)
      window.removeEventListener('beforeunload', beforeUnload)
    },
  }
}

export function guardHistory(dialog: HTMLDialogElement, leave: (href: string) => void, slot: HistorySlot) {
  const navigation = navigationAPI()
  const current = (): Entry => ({
    href: location.href,
    index: navigation?.currentEntry?.index ?? history.state?.stepUIIndex,
  })
  let original = current()
  let target: Entry | undefined
  let restoring = false
  const matches = (a: Entry | undefined, b: Entry) => a?.index === b.index && a?.href === b.href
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
    if (dialog.returnValue !== 'leave' || !destination || !matches(original, current())) return
    // A replayed history.go may never emit navigate or popstate. Consume
    // consent here, for exactly one replacement of the confirmed URL.
    leave(destination.href)
  }
  const onNavigate = (event: Event) => {
    const { navigationType, destination } = event as Event & {
      navigationType: string
      destination: { sameDocument: boolean, url: string, index: number }
    }
    const next = { href: destination.url, index: destination.index }
    if (restoring || navigationType !== 'traverse' || !destination.sameDocument || destination.index < 0) return
    // pushState and replaceState can also change the fragment without popstate.
    original = current()
    if (!event.cancelable || samePage(next)) return
    event.preventDefault()
    target = next
    ask()
  }
  const onHistory = (event: PopStateEvent) => {
    const next = current()
    if (restoring && matches(original, next)) {
      restoring = false
      event.stopImmediatePropagation()
      ask()
      return
    }
    if (samePage(next)) {
      original = next
      restoring = false
      target = undefined
      return
    }
    // Restore before prompting so Next cannot unmount the unsaved result.
    event.stopImmediatePropagation()
    target = next
    restoring = true
    history.go(original.index - next.index)
  }
  if (!navigation) window.addEventListener('step-ui-history-write', onWrite)
  navigation?.addEventListener('navigate', onNavigate, true)
  dialog.addEventListener('close', decide)
  if (navigation) window.addEventListener('popstate', onHistory, true)
  else slot.current = onHistory
  return () => {
    window.removeEventListener('step-ui-history-write', onWrite)
    navigation?.removeEventListener('navigate', onNavigate, true)
    dialog.removeEventListener('close', decide)
    if (navigation) window.removeEventListener('popstate', onHistory, true)
    else if (slot.current === onHistory) slot.current = null
  }
}
