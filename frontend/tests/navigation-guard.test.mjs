import assert from 'node:assert/strict'
import test from 'node:test'
import { getEventListeners } from 'node:events'
import { readFileSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { compileFunction } from 'node:vm'

const source = readFileSync(new URL('../src/lib/guard-history.ts', import.meta.url), 'utf8')
const load = compileFunction(stripTypeScriptTypes(source.replaceAll('export function ', 'function ')) +
  '\nreturn { trackHistory, guardHistory, guardUnload }', ['window', 'history', 'location', 'History', 'PopStateEvent'])

// Queue traversals like a browser. In particular, go() outside the stack does nothing.
function fixture(api, last = '/issue#two', unmountOnRoute = false, duplicate = false) {
  class PopStateEvent extends Event {
    constructor(type, { state }) { super(type); this.state = state }
  }
  const window = new EventTarget()
  const location = new URL('https://ui.test/inventory')
  const entries = [{ href: location.href, state: { __NA: true } }]
  const queue = [], leaves = [], jumps = [], replacements = []
  let index = 0
  let cancelable = true
  let abortNext = false
  let skipNavigation = false
  let aborted = 0
  class History {
    get state() { return entries[index].state }
    replaceState(state, title, url) {
      if (url) location.href = new URL(url, location).href
      entries[index] = { href: location.href, state }
    }
    pushState(state, title, url) {
      entries.splice(++index)
      History.prototype.replaceState.call(this, state, title, url)
    }
    go(delta) { jumps.push(delta); queue.push({ next: index + delta }) }
  }
  const history = new History()
  const requests = []
  const entry = index => ({ index, key: 'key-' + index })
  if (api) window.navigation = Object.assign(new EventTarget(), {
    currentEntry: entry(index),
    traverseTo(key, { info }) {
      requests.push(key)
      const next = entries.findIndex((_, i) => entry(i).key === key)
      const result = Promise.withResolvers()
      if (skipNavigation) result.reject(new Error('interrupted before navigate'))
      else queue.push({ next, info, result })
      return { committed: result.promise, finished: result.promise }
    },
  })
  let dispatchLater
  function flush(deferPop = false) {
    while (queue.length) {
      const { next, info, result } = queue.shift()
      if (!entries[next]) continue
      if (api) {
        const controller = new AbortController()
        const event = Object.assign(new Event('navigate', { cancelable }), {
          info, signal: controller.signal, navigationType: 'traverse', destination: { sameDocument: true, ...entry(next), url: entries[next].href },
        })
        if (!window.navigation.dispatchEvent(event)) continue
        if (abortNext) {
          abortNext = false
          controller.abort()
          aborted++
          result?.reject(new Error('aborted during navigate'))
          continue
        }
        window.navigation.currentEntry = entry(next)
      }
      index = next
      location.href = entries[next].href
      const dispatch = () => window.dispatchEvent(new PopStateEvent('popstate', { state: history.state }))
      if (deferPop) dispatchLater = dispatch
      else dispatch()
      result?.resolve()
    }
  }
  const { trackHistory, guardHistory, guardUnload } = load(window, history, location, History, PopStateEvent)
  const slot = { current: null }
  const cleanup = trackHistory(slot)
  // Simulate a listener interrupting the synchronous legacy handoff.
  window.addEventListener('popstate', event => {
    if (skipNavigation) event.stopImmediatePropagation()
  }, { capture: true })
  // The router starts listening at mount, before a result exists. A later
  // listener cannot undo the router's synchronous teardown of the form.
  const routed = []
  let stop
  window.addEventListener('popstate', event => {
    routed.push(location.href)
    if (stop && location.pathname !== '/issue') {
      assert.deepEqual(event.state, history.state)
      leaves.push(location.href)
    }
    if (unmountOnRoute && location.pathname !== '/issue') stop?.()
  }, { capture: true })
  const push = url => {
    history.pushState({ __NA: true }, '', url)
    if (api) window.navigation.currentEntry = entry(index)
  }
  push('/issue#one')
  if (duplicate) push('/inventory')
  push(last)
  const dialog = Object.assign(new EventTarget(), { open: false, showModal() { this.open = true }, close(value) { this.open = false; this.returnValue = value } })
  if (last === '/archive') { history.go(-1); flush() }
  // A direct document replacement can be requested but never commit.
  // Keep the observed requests separate from completed exits.
  const unload = guardUnload()
  const pending = []
  const wouldPrompt = () => {
    const event = new Event('beforeunload', { cancelable: true })
    Object.defineProperty(event, 'returnValue', { writable: true, value: true })
    window.dispatchEvent(event)
    return event.defaultPrevented
  }
  location.replace = href => {
    replacements.push(href)
    if (skipNavigation) return
    if (api) {
      const controller = new AbortController()
      window.navigation.dispatchEvent(Object.assign(new Event('navigate'), {
        signal: controller.signal, navigationType: 'replace',
        destination: { sameDocument: false, index: -1, url: href },
      }))
      if (abortNext) {
        abortNext = false
        controller.abort()
        aborted++
        return
      }
    } else {
      assert.equal(wouldPrompt(), false, 'duplicate unload prompt')
    }
    pending.push(href)
  }
  const commit = () => {
    for (const href of pending.splice(0)) {
      if (api) assert.equal(wouldPrompt(), false, 'duplicate delayed unload prompt')
      entries[index].href = location.href = href
      leaves.push(href)
    }
  }
  stop = guardHistory(dialog, slot)
  return {
    entries, jumps, leaves, requests, dialog, location, push, routed, stop, replacements, commit, wouldPrompt,
    get index() { return index },
    get listeners() { return getEventListeners(window, 'popstate') },
    get aborted() { return aborted },
    go(delta) { history.go(delta); flush() },
    nonCancelable() { cancelable = false },
    abortTraversal() { abortNext = true },
    flush,
    deliverPop() { dispatchLater() },
    replace(skip = false) {
      skipNavigation = skip
      unload.leave('https://ui.test/archive', true)
      skipNavigation = false
    },
    decide(value, skip = false, delay = false) {
      assert(dialog.open)
      dialog.open = false
      dialog.returnValue = value
      skipNavigation = skip
      dialog.dispatchEvent(new Event('close'))
      skipNavigation = false
      if (skip) {
        // Only the handoff is blocked. A legacy recovery go() must run.
        if (api) queue.length = 0
        pending.length = 0
      }
      if (!delay) { flush(); commit() }
    },
    close() { stop(); unload.dispose(); cleanup?.() },
  }
}

for (const api of [true, false]) {
  test('fragment Back then confirmed Back targets inventory, Navigation API=' + api, t => {
    const f = fixture(api)
    t.after(f.close)
    f.go(-1)
    assert.equal(f.location.hash, '#one')
    assert(!f.dialog.open)
    f.go(-1)
    assert.equal(f.index, api ? 1 : 0)
    f.decide('leave')
    assert.deepEqual(f.jumps, [-1, -1])
    assert.deepEqual(f.requests, api ? ['key-0'] : [])
    assert.deepEqual(f.replacements, [])
    assert.deepEqual(f.leaves, ['https://ui.test/inventory'])
  })

  test('interrupted approval cannot authorize a different traversal, Navigation API=' + api, t => {
    const f = fixture(api)
    t.after(f.close)
    f.go(-2)
    if (api) f.decide('leave', true)
    else {
      f.go(2)
      f.dialog.returnValue = 'leave'
      f.dialog.dispatchEvent(new Event('close'))
    }
    f.go(-1)
    assert.deepEqual(f.leaves, [])
    f.go(-1)
    assert(f.dialog.open)
    assert.deepEqual(f.leaves, [])
  })
}

test('Stay preserves both directions and router state without Navigation API', t => {
  const f = fixture(false, '/archive')
  t.after(f.close)
  const original = structuredClone(f.entries)
  for (const delta of [-1, 1]) {
    f.go(delta)
    f.decide('stay')
    assert.equal(f.location.hash, '#one')
    assert.deepEqual(f.entries, original)
    assert.equal(f.jumps.at(-1), -delta)
    assert(f.entries.every(entry => entry.state.__NA))
  }
  f.go(1)
  f.decide('leave')
  assert.deepEqual(f.leaves, ['https://ui.test/archive'])
})

test('fragment pushed while guarded is restored without Navigation API', t => {
  const f = fixture(false)
  t.after(f.close)
  f.push('/issue#three')
  f.go(-3)
  f.decide('stay')
  assert.equal(f.location.hash, '#three')
  assert.equal(f.entries.length, 4)
})

test('aborted navigation requires fresh consent even for the same entry', t => {
  const f = fixture(true)
  t.after(f.close)
  f.go(-2)
  f.abortTraversal()
  f.decide('leave')
  assert.equal(f.aborted, 1)
  f.go(-2)
  assert.deepEqual(f.requests, ['key-0'])
  assert.deepEqual(f.replacements, [])
  assert(f.dialog.open)
  assert.deepEqual(f.leaves, [])
})

test('legacy capture precedes the router even when the result arrives later', t => {
  const f = fixture(false, '/archive', true)
  t.after(f.close)
  assert.deepEqual(f.routed, ['https://ui.test/issue#one'])
  f.routed.length = 0
  for (const delta of [-1, 1]) {
    f.go(delta)
    assert.deepEqual(f.routed, [])
    f.decide('stay')
    assert.equal(f.location.href, 'https://ui.test/issue#one')
  }
  // Saving the result must release navigation to the router.
  f.stop()
  f.go(-1)
  assert.deepEqual(f.routed, ['https://ui.test/inventory'])
})

test('interrupted legacy confirmation cannot authorize a later visit to the same entry', t => {
  const f = fixture(false)
  t.after(f.close)
  f.go(-2)
  assert(f.dialog.open)
  // Browser Forward while the modal is open supersedes the first Back.
  f.go(2)
  f.dialog.returnValue = 'leave'
  f.dialog.dispatchEvent(new Event('close'))
  assert.deepEqual(f.leaves, [])
  f.go(-2)
  assert(f.dialog.open)
  assert.deepEqual(f.leaves, [])
  f.decide('stay')
  assert.deepEqual(f.jumps, [-2, 2, -2, 2])
  assert.equal(f.location.hash, '#two')
  assert.deepEqual(f.leaves, [])
})

for (const api of [true, false]) {
  test('delayed replacement commits once without another traversal, Navigation API=' + api, async t => {
    const f = fixture(api, '/archive')
    t.after(f.close)
    const moves = [...f.jumps]
    f.replace()
    assert.deepEqual(f.replacements, ['https://ui.test/archive'])
    assert.deepEqual(f.leaves, [])
    assert.deepEqual(f.jumps, moves)
    await new Promise(resolve => setImmediate(resolve))
    f.commit()
    assert(f.wouldPrompt())
    assert.deepEqual(f.leaves, ['https://ui.test/archive'])
    assert.deepEqual(f.jumps, moves)
  })
}

test('interruption before navigate requires fresh consent for the exact same entry', t => {
  const f = fixture(true)
  t.after(f.close)
  f.go(-2)
  f.decide('leave', true)
  f.go(-2)
  assert.deepEqual(f.jumps, [-2, -2])
  assert.deepEqual(f.requests, ['key-0'])
  assert.deepEqual(f.replacements, [])
  assert.deepEqual(f.leaves, [])
  assert(f.dialog.open)
  assert.equal(f.location.hash, '#two')
  f.decide('stay')
  assert.deepEqual(f.leaves, [])
})

for (const api of [true, false]) {
  test('missing replacement cannot suppress a later unload, Navigation API=' + api, t => {
    const f = fixture(api)
    t.after(f.close)
    f.replace(true)
    assert(f.wouldPrompt())
  })
}

test('aborted replacement cannot suppress a later unload', t => {
  const f = fixture(true)
  t.after(f.close)
  f.abortTraversal()
  f.replace()
  assert.equal(f.aborted, 1)
  assert(f.wouldPrompt())
})

for (const api of [true, false]) {
  for (const delta of [-2, 1]) {
    test('confirmed traversal preserves position and neighbours, delta=' + delta + ', API=' + api, t => {
      const f = fixture(api, delta > 0 ? '/archive' : '/issue#two')
      t.after(f.close)
      const before = structuredClone(f.entries)
      const start = f.index
      f.go(delta)
      f.decide('leave')
      assert.equal(f.index, start + delta)
      assert.deepEqual(f.entries, before)
      assert.deepEqual(f.leaves, [before[start + delta].href])
      f.stop()
      const step = Math.sign(delta)
      for (let i = 1; i <= Math.abs(delta); i++) {
        f.go(-step)
        assert.equal(f.index, start + delta - i * step)
        assert.equal(f.location.href, before[f.index].href)
      }
      f.go(delta)
      assert.equal(f.index, start + delta)
      assert.equal(f.location.href, before[start + delta].href)
    })
  }
}

test('non-cancelable Back restores before asking and commits only the chosen key', t => {
  const f = fixture(true)
  t.after(f.close)
  f.nonCancelable()
  const before = structuredClone(f.entries)
  for (const decision of ['stay', 'leave']) {
    f.go(-2)
    assert.equal(f.index, 2)
    assert(f.dialog.open)
    assert.deepEqual(f.routed, [])
    f.decide(decision)
  }
  assert.equal(f.index, 0)
  assert.deepEqual(f.entries, before)
  assert.deepEqual(f.requests, ['key-0'])
  assert.deepEqual(f.routed, ['https://ui.test/inventory'])
})

test('delayed keyed traversal delivers one router event and preserves forward history', async t => {
  const f = fixture(true)
  t.after(f.close)
  f.go(-2)
  f.decide('leave', false, true)
  assert.equal(f.index, 2)
  assert.deepEqual(f.routed, [])
  await new Promise(resolve => setImmediate(resolve))
  f.flush()
  assert.equal(f.index, 0)
  assert.deepEqual(f.routed, ['https://ui.test/inventory'])
  assert.deepEqual(f.replacements, [])
  f.stop()
  f.go(1)
  assert.equal(f.location.hash, '#one')
})

for (const api of [true, false]) {
  test('duplicate inventory URLs retain distinct positions, API=' + api, t => {
    const f = fixture(api, '/issue#two', false, true)
    t.after(f.close)
    const before = structuredClone(f.entries)
    f.go(-3)
    f.decide('leave')
    assert.equal(f.index, 0)
    assert.deepEqual(f.leaves, ['https://ui.test/inventory'])
    assert.deepEqual(f.entries, before)
    assert.deepEqual(f.replacements, [])
    f.stop()
    for (const index of [1, 2, 3, 2, 1, 0]) {
      f.go(index - f.index)
      assert.equal(f.index, index)
      assert.equal(f.location.href, before[index].href)
    }
  })
}

for (const delta of [-2, 1]) {
  test('interrupted legacy router handoff restores the guarded entry, delta=' + delta, t => {
    const f = fixture(false, delta > 0 ? '/archive' : '/issue#two')
    t.after(f.close)
    const start = f.index
    const entries = structuredClone(f.entries)
    const listeners = f.listeners
    const routed = [...f.routed]
    const jumps = [...f.jumps]
    f.go(delta)
    assert.equal(f.index, start + delta)
    f.decide('leave', true)
    assert.equal(f.index, start)
    assert.equal(f.location.href, entries[start].href)
    assert.deepEqual(f.jumps, [...jumps, delta, -delta])
    assert.deepEqual(f.entries, entries)
    assert.deepEqual(f.listeners, listeners)
    assert.deepEqual(f.routed, routed)
    assert.deepEqual(f.leaves, [])
    assert(f.wouldPrompt())
    assert(!f.dialog.open)

    f.go(delta)
    assert(f.dialog.open)
    assert.deepEqual(f.leaves, [])
    f.decide('stay')
    assert.equal(f.index, start)
    assert.equal(f.location.href, entries[start].href)
    assert.deepEqual(f.routed, routed)

    f.go(delta)
    assert(f.dialog.open)
    f.decide('leave')
    assert.equal(f.index, start + delta)
    assert.equal(f.location.href, entries[start + delta].href)
    assert.deepEqual(f.leaves, [entries[start + delta].href])
    assert.deepEqual(f.routed, [...routed, entries[start + delta].href])
    assert.deepEqual(f.entries, entries)
    assert.deepEqual(f.listeners, listeners)
    assert.deepEqual(f.replacements, [])
  })
}

test('a keyed traversal may finish before the browser delivers popstate', async t => {
  const f = fixture(true)
  t.after(f.close)
  f.go(-2)
  f.decide('leave', false, true)
  f.flush(true)
  assert.deepEqual(f.routed, [])
  await new Promise(resolve => setImmediate(resolve))
  f.deliverPop()
  f.flush()
  assert.equal(f.index, 0)
  assert.deepEqual(f.routed, ['https://ui.test/inventory'])
  assert(!f.dialog.open)
})
