import assert from 'node:assert/strict'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { compileFunction } from 'node:vm'

const source = readFileSync(new URL('../src/lib/guard-history.ts', import.meta.url), 'utf8')
const load = compileFunction(stripTypeScriptTypes(source.replaceAll('export function ', 'function ')) +
  '\nreturn { trackHistory, guardHistory, guardUnload }', ['window', 'history', 'location', 'History'])

// Queue traversals like a browser. In particular, go() outside the stack does nothing.
function fixture(api, last = '/issue#two', unmountOnRoute = false) {
  const window = new EventTarget()
  const location = new URL('https://ui.test/inventory')
  const entries = [{ href: location.href, state: { __NA: true } }]
  const queue = [], leaves = [], jumps = [], replacements = []
  let index = 0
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
    go(delta) { jumps.push(delta); queue.push(delta) }
  }
  const history = new History()
  if (api) window.navigation = Object.assign(new EventTarget(), { currentEntry: { index } })
  function flush() {
    while (queue.length) {
      const next = index + queue.shift()
      if (!entries[next]) continue
      if (api) {
        const controller = new AbortController()
        const event = Object.assign(new Event('navigate', { cancelable: true }), {
          signal: controller.signal, navigationType: 'traverse', destination: { sameDocument: true, index: next, url: entries[next].href },
        })
        if (!window.navigation.dispatchEvent(event)) continue
        if (abortNext) {
          abortNext = false
          controller.abort()
          continue
        }
        window.navigation.currentEntry.index = next
      }
      index = next
      location.href = entries[next].href
      window.dispatchEvent(Object.assign(new Event('popstate'), { state: history.state }))
    }
  }
  const { trackHistory, guardHistory, guardUnload } = load(window, history, location, History)
  const slot = { current: null }
  const cleanup = trackHistory(slot)
  // The router starts listening at mount, before a result exists. A later
  // listener cannot undo the router's synchronous teardown of the form.
  const routed = []
  let stop
  window.addEventListener('popstate', () => {
    routed.push(location.href)
    if (unmountOnRoute && location.pathname !== '/issue') stop?.()
  }, true)
  const push = url => {
    history.pushState({ __NA: true }, '', url)
    if (api) window.navigation.currentEntry.index = index
  }
  push('/issue#one')
  push(last)
  const dialog = Object.assign(new EventTarget(), { open: false, showModal() { this.open = true } })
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
      leaves.push(href)
    }
  }
  stop = guardHistory(dialog, href => unload.leave(href, true), slot)
  return {
    entries, jumps, leaves, dialog, location, push, routed, stop, replacements, commit, wouldPrompt,
    get aborted() { return aborted },
    go(delta) { history.go(delta); flush() },
    abortTraversal() { abortNext = true },
    decide(value, skip = false, delay = false) {
      assert(dialog.open)
      dialog.open = false
      dialog.returnValue = value
      skipNavigation = skip
      dialog.dispatchEvent(new Event('close'))
      skipNavigation = false
      if (skip) {
        queue.length = 0
        pending.length = 0
      }
      flush()
      if (!delay) commit()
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
    assert.equal(f.location.hash, '#one')
    f.decide('leave')
    assert.deepEqual(f.jumps, api ? [-1, -1] : [-1, -1, 1])
    assert.deepEqual(f.replacements, ['https://ui.test/inventory'])
    assert.deepEqual(f.leaves, ['https://ui.test/inventory'])
  })

  test('interrupted approval cannot authorize a different traversal, Navigation API=' + api, t => {
    const f = fixture(api)
    t.after(f.close)
    f.go(-2)
    f.decide('leave', true)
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
  assert.deepEqual(f.replacements, ['https://ui.test/inventory'])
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

test('interrupted legacy exit requires fresh consent for the exact same entry', t => {
  const f = fixture(false)
  t.after(f.close)
  f.go(-2)
  f.decide('leave', true)
  f.go(-2)
  assert.deepEqual(f.leaves, [])
  assert.deepEqual(f.replacements, ['https://ui.test/inventory'])
  assert.deepEqual(f.jumps, [-2, 2, -2, 2])
  assert(f.dialog.open)
  assert.equal(f.location.hash, '#two')
  f.decide('stay')
  assert.deepEqual(f.leaves, [])
})

for (const api of [true, false]) {
  test('delayed replacement commits once without another traversal, Navigation API=' + api, async t => {
    const f = fixture(api, '/archive')
    t.after(f.close)
    f.go(1)
    const moves = [...f.jumps]
    f.decide('leave', false, true)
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
  assert.deepEqual(f.replacements, ['https://ui.test/inventory'])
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
    f.go(-2)
    f.decide('leave', true)
    assert(f.wouldPrompt())
  })
}

test('aborted replacement cannot suppress a later unload', t => {
  const f = fixture(true)
  t.after(f.close)
  f.go(-2)
  f.abortTraversal()
  f.decide('leave')
  assert.equal(f.aborted, 1)
  assert(f.wouldPrompt())
})
