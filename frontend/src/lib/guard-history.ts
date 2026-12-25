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

export function guardHistory(dialog: HTMLDialogElement, leave: (href: string, mode: 'direct' | 'traversed') => void, slot: HistorySlot) {
  const navigation = navigationAPI()
  const current = (): Entry => ({
    href: location.href,
    index: navigation?.currentEntry?.index ?? history.state?.stepUIIndex,
  })
  let original = current()
  let target: Entry | undefined
  let restoring = false
  let approved: Entry | undefined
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
      approved = undefined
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
    if (!navigation) {
      // A missing popstate is indistinguishable from a later Back to the
      // same entry. Consume this decision now, without replaying history.
      leave(destination.href, 'direct')
      return
    }
    approved = destination
    history.go(destination.index - original.index)
  }
  const onNavigate = (event: Event) => {
    const { navigationType, destination, signal } = event as Event & {
      signal: AbortSignal
      navigationType: string
      destination: { sameDocument: boolean, url: string, index: number }
    }
    const next = { href: destination.url, index: destination.index }
    if (navigationType === 'traverse' && destination.sameDocument && matches(approved, next)) {
      // Another listener or the browser may still cancel this traversal.
      const attempt = approved
      signal.addEventListener('abort', () => {
        if (approved === attempt) approved = undefined
      }, { once: true })
      return
    }
    approved = undefined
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
    const allowed = matches(approved, next)
    approved = undefined
    if (allowed) {
      event.stopImmediatePropagation()
      leave(next.href, 'traversed')
      return
    }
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
