import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import test from 'node:test'
import { compileFunction } from 'node:vm'
import { Window } from 'happy-dom'
import { act, createElement } from 'react'
import ts from 'typescript'

function load(file, mocks = {}) {
  const url = new URL('../src/' + file, import.meta.url)
  const require = createRequire(url)
  const { outputText } = ts.transpileModule(readFileSync(url, 'utf8'), {
    fileName: file,
    compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  })
  const exports = {}
  compileFunction(outputText, ['exports', 'require'])(exports, name => mocks[name] ?? require(name))
  return exports
}

const server = {
  id: 'source', cn: 'service.example.test', serial: '123456789012345678901234567890123456789',
  sans: ['alias.example.test'], status: 'active', key_strategy: 'server', key_type: 'ec-p256',
  created_at: '2025-01-01T12:00:00Z', not_after: '2099-01-01T12:00:00Z', requested_validity_days: 30,
}
const failed = { ...server, id: 'replacement', serial: '9876543210', key_delivery: 'failed' }
const csr = { ...server, id: 'device', key_strategy: 'csr', cn: 'device.example.test', serial: '456' }
const scope = /recorded by this Step UI instance.*ACME.*may be missing/
const reissue = 'Reissue with a new key'
const recovery = 'Review recovery options'
const find = selector => document.querySelector(selector)
const click = selector => act(async () => find(selector).click())
const details = 'button[aria-label^="Details for "]'
const revoke = 'button[aria-label^="Revoke certificate for "]'
const archive = 'button[aria-label^="Archive certificate for "]'

async function continueToReissue() {
  const button = [...document.querySelectorAll('button')].find(item => item.textContent === 'Continue to reissue anyway')
  assert.ok(button)
  await act(async () => button.click())
}

async function enterText(selector, value) {
  const field = find(selector)
  const prototype = field instanceof window.HTMLTextAreaElement
    ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype
  await act(async () => {
    Object.getOwnPropertyDescriptor(prototype, 'value').set.call(field, value)
    field.dispatchEvent(new window.Event('input', { bubbles: true }))
  })
}

function setup(t, certificates, role = 'admin', width = role === 'viewer' ? 390 : 1280) {
  const window = new Window({ width })
  // Happy DOM omits the default size that react-hook-form uses to detect edited selects.
  if (!('size' in window.HTMLSelectElement.prototype)) window.HTMLSelectElement.prototype.size = 0
  const ui = { certificates, inventoryReads: 0, archiveReads: 0, downloadReads: 0, posts: [], errors: [], successes: [], approve: false }
  Object.assign(globalThis, {
    window, document: window.document, HTMLElement: window.HTMLElement, IS_REACT_ACT_ENVIRONMENT: true,
    confirm: text => { ui.prompt = text; return ui.approve },
  })
  const root = createRequire(import.meta.url)('react-dom/client').createRoot(document.body)
  t.after(async () => {
    await act(() => root.unmount())
    await window.happyDOM.close()
    for (const key of ['window', 'document', 'HTMLElement', 'confirm', 'IS_REACT_ACT_ENVIRONMENT']) delete globalThis[key]
  })
  const http = {
    interceptors: { request: { use() {} } },
    async get(path) {
      if (path === '/api/settings/ca') {
        await ui.settingsDelay
        return { data: ui.settings ?? {} }
      }
      if (path.endsWith('/download')) ui.downloadReads++
      if (path === '/api/certs' || path === '/api/certs/archived') {
        if (path === '/api/certs') {
          ui.inventoryReads++
          await ui.inventoryDelay
        } else {
          ui.archiveReads++
          await ui.archiveDelay
        }
        if (ui.offline) throw new Error('Offline')
        return { data: { certificates: ui.certificates } }
      }
      await ui.sourceDelay
      if (ui.sourceError) throw ui.sourceError
      return { data: { certificate: certificates.find(c => path === '/api/certs/' + c.id) } }
    },
    async post(path, body) {
      ui.posts.push({ path, body })
      await ui.postDelay
      if (ui.networkFailure) throw new Error('Network request failed')
      if (ui.problem) throw { response: ui.problem }
      return { data: ui.result }
    },
  }
  const mocks = {
    '@/lib/api': load('lib/api.ts', { axios: { default: { create: () => http } } }),
    '@/contexts/AuthContext': { useAuth: () => ({ admin: { role } }) },
    '@/app/navigation': { PageTitle: ({ children }) => createElement('div', { className: 'title-row' },
      createElement('button', { type: 'button', 'aria-label': 'Open navigation' }), createElement('h1', null, children)) },
    '@/lib/navigation-guard': { useRegisterNavigationGuard() {} },
    '@/lib/utils': load('lib/utils.ts'),
    '@/lib/copy-to-clipboard': {},
    '@/lib/pfx': load('lib/pfx.ts'),
    '@/components/Modal': load('components/Modal.tsx'),
    '@/components/TerminalDownload': {},
    '@/components/KeyTypeOptions': load('components/KeyTypeOptions.tsx'),
    '@/components/ValidityOptions': load('components/ValidityOptions.tsx'),
    'next/link': { default: 'a' },
    'next/navigation': { useSearchParams: () => {
      if (ui.searchDelay) throw ui.searchDelay
      return new URLSearchParams(ui.search)
    } },
    'react-hot-toast': { toast: { success: text => ui.successes.push(text), error: text => ui.errors.push(text) } },
  }
  mocks['@/components/IssuanceDefaults'] = load('components/IssuanceDefaults.tsx', mocks)
  let Page
  let currentPage
  ui.render = async (href, { reusePage = false } = {}) => {
    const [page, search] = href.split('?')
    ui.search = search
    if (!reusePage || page !== currentPage) Page = load('app' + page + '/page.tsx', mocks).default
    currentPage = page
    await act(async () => root.render(createElement(Page)))
  }
  return ui
}

for (const role of ['admin', 'viewer']) {
  test(role + ' sees the inventory scope with records, filters and no records', async t => {
    const ui = setup(t, [], role)
    await ui.render('/inventory')
    assert.match(document.body.textContent, scope)
    assert.match(find('.empty-state').textContent, /No records in Inventory.*Archive.*Step CA/)
    ui.certificates = [server, failed, { ...csr, status: 'revoked' }]
    await ui.render('/inventory')
    assert.match(document.body.textContent, scope)
    assert.match(find('tbody').textContent, role === 'viewer'
      ? /Key delivery failed.*Contact an administrator with this serial/
      : /Key delivery failed.*Revoke this serial promptly.*Reissue leaves the original active/)
    assert.equal(document.querySelectorAll('tbody tr').length, 3)
    if (role === 'viewer') {
      assert.equal(find(`tbody a, tbody button:not(${details})`), null)
      await click(details)
      assert.match(find('dialog').textContent, new RegExp(server.serial))
      await click('button[aria-label="Close dialog"]')
    }
    await act(async () => {
      find('#status').value = 'expired'
      find('#status').dispatchEvent(new window.Event('change', { bubbles: true }))
    })
    assert.match(document.body.textContent, scope)
    assert.match(find('.empty-state').textContent, /No matching records.*Clear the filters.*Step CA/)
    const clear = find('.clear-filters')
    clear.focus()
    assert.equal(document.activeElement, clear)
    await click('.clear-filters')
    assert.equal(clear.disabled, true)
    assert.equal(document.activeElement, find('#search'))
    assert.equal(document.querySelectorAll('tbody tr').length, 3)
    assert.deepEqual(ui.posts, [])
  })
}

for (const role of ['admin', 'viewer']) {
  test(role + ' returns focus to the filtered row after Escape or Close', async t => {
    const worker = { ...failed, cn: 'worker.example.test' }
    const ui = setup(t, [server, worker], role)
    await ui.render('/inventory')
    await enterText('#search', 'worker')
    assert.equal(document.querySelectorAll('tbody tr').length, 1)
    const opener = find(details)
    assert.equal(opener.getAttribute('aria-label'), `Details for ${worker.cn}, serial ${worker.serial}`)
    opener.focus()
    await click(details)
    assert.ok(find('dialog').open)
    find('dialog button').focus()
    // The browser dispatches cancel on Escape. Happy DOM does not simulate that key default.
    await act(async () => find('dialog').dispatchEvent(new window.Event('cancel', { cancelable: true })))
    assert.equal(find('dialog'), null)
    assert.equal(document.activeElement, opener)
    await click(details)
    const close = [...document.querySelectorAll('dialog button')].find(button => button.textContent === 'Close')
    await act(async () => close.click())
    assert.equal(find('dialog'), null)
    assert.equal(document.activeElement, opener)
    assert.deepEqual(ui.posts, [])
  })
}

test('Details restores focus to the filter if the opener is gone', async t => {
  const ui = setup(t, [server], 'viewer')
  await ui.render('/inventory')
  await click(details)
  await enterText('#search', 'no matching row')
  assert.equal(find(details), null)
  await click('[aria-label="Close dialog"]')
  assert.equal(document.activeElement, find('#search'))
  assert.deepEqual(ui.posts, [])
})

test('Inventory blocks writes and opening Details from confirmation through the refresh', async t => {
  t.mock.method(console, 'error', () => {})
  const archivable = { ...server, id: 'expired', serial: '123', status: 'expired', not_after: '2025-02-01T00:00:00Z' }
  const ui = setup(t, [failed, archivable])
  const confirmation = t.mock.method(globalThis, 'confirm')
  await ui.render('/inventory')
  const revokeButton = find(revoke)
  const archiveButton = find(archive)
  const detailsButton = find(details)
  const write = Promise.withResolvers()
  const refresh = Promise.withResolvers()
  ui.postDelay = write.promise
  ui.inventoryDelay = refresh.promise
  ui.approve = true
  ui.offline = true
  revokeButton.focus()
  await act(async () => {
    revokeButton.click()
    revokeButton.click()
    archiveButton.click()
    detailsButton.click()
  })
  assert.equal(confirmation.mock.callCount(), 1)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/replacement/revoke'])
  assert.equal(document.activeElement, revokeButton)
  assert.equal(find('dialog'), null)
  assert.ok([...document.querySelectorAll('tbody button')].every(button => button.getAttribute('aria-disabled') === 'true'))
  assert.ok([...document.querySelectorAll('tbody button')].every(button => !button.disabled))
  assert.ok([...document.querySelectorAll('[role=status]')].some(status => /Updating the certificate inventory/.test(status.textContent)))

  await act(async () => write.resolve())
  assert.equal(ui.inventoryReads, 2)
  detailsButton.focus()
  await act(async () => {
    detailsButton.click()
    archiveButton.click()
    revokeButton.click()
  })
  assert.equal(document.activeElement, detailsButton)
  assert.equal(find('dialog'), null)
  assert.equal(confirmation.mock.callCount(), 1)
  assert.equal(ui.posts.length, 1)

  await act(async () => refresh.resolve())
  assert.match(find('[role=alert]').textContent, /Certificate revoked.*Could not refresh/)
  assert.equal(document.activeElement, find('.error-panel button'))
  ui.offline = false
  ui.certificates = [{ ...failed, status: 'revoked' }, archivable]
  await click('.error-panel button')
  assert.equal(document.activeElement, find('#search'))
  assert.equal(ui.posts.length, 1)
  assert.ok([...document.querySelectorAll('tbody button')].every(button => button.getAttribute('aria-disabled') === 'false'))
  await click(details)
  assert.match(find('dialog').textContent, /Statusrevoked/i)
  await click('button[aria-label="Close dialog"]')
  assert.equal(find('dialog'), null)
  ui.certificates = [archivable]
  await click(archive)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/replacement/revoke', '/api/certs/replacement/archive'])
})

test('Details loses stale data and returns focus to Try again when an in-flight refresh fails', async t => {
  t.mock.method(console, 'error', () => {})
  const ui = setup(t, [server])
  await ui.render('/inventory')
  const refresh = Promise.withResolvers()
  ui.inventoryDelay = refresh.promise
  ui.approve = true
  ui.offline = true
  // Select Details before the dialog has mounted, then start the write in the same commit.
  await act(async () => {
    find(details).focus()
    find(details).click()
    find(revoke).click()
  })
  assert.ok(find('dialog')?.open)
  find('[aria-label="Close dialog"]').focus()
  await act(async () => refresh.resolve())
  assert.equal(find('dialog'), null)
  assert.equal(document.activeElement, find('.error-panel button'))
  ui.offline = false
  ui.certificates = [{ ...server, status: 'revoked' }]
  await click('.error-panel button')
  assert.equal(find('dialog'), null)
  assert.equal(document.activeElement, find('#search'))
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/revoke'])
})

test('Details already selected when a write starts reflects the refreshed certificate', async t => {
  const ui = setup(t, [server])
  await ui.render('/inventory')
  const refresh = Promise.withResolvers()
  ui.inventoryDelay = refresh.promise
  ui.approve = true
  const opener = find(details)
  await act(async () => {
    opener.focus()
    opener.click()
    find(revoke).click()
  })
  assert.match(find('dialog').textContent, /StatusActive/)
  ui.certificates = [{ ...server, status: 'revoked' }]
  await act(async () => refresh.resolve())
  assert.match(find('dialog').textContent, /Statusrevoked/i)
  await click('[aria-label="Close dialog"]')
  assert.equal(document.activeElement, opener)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/revoke'])
})

test('slow inventory keeps its shell, title and focus through the first read', async t => {
  const ui = setup(t, [server])
  const delay = Promise.withResolvers()
  ui.inventoryDelay = delay.promise
  await ui.render('/inventory')
  const shell = find('.page-shell')
  const heading = find('h1')
  assert.equal(heading.textContent, 'Certificate inventory')
  assert.match(shell.querySelector('.loading-area [role=status]').textContent, /Loading/)
  assert.match(shell.textContent, scope)
  heading.tabIndex = -1
  heading.focus()
  await act(async () => delay.resolve())
  assert.equal(find('.page-shell'), shell)
  assert.equal(find('h1'), heading)
  assert.equal(document.activeElement, heading)
  assert.equal(find('.loading-area'), null)
  assert.ok(find('tbody').textContent.includes(server.cn))
})

for (const list of ['inventory', 'archive']) {
  test(`${list} announces one initial load error and prevents repeated retry until the request settles`, async t => {
    t.mock.method(console, 'error', () => {})
    const ui = setup(t, [server])
    ui.offline = true
    await ui.render('/' + list)
    assert.match(find('[role=alert]').textContent, new RegExp(`^Could not load the certificate ${list}\\.$`))
    assert.equal(document.querySelectorAll('[role=alert]').length, 1)
    assert.equal(find('.error-panel button').textContent, 'Try again')
    assert.equal(find('.empty-state'), null)
    assert.deepEqual(ui.errors, [])
    const delay = Promise.withResolvers()
    ui[list + 'Delay'] = delay.promise
    const tryAgain = find('.error-panel button')
    await act(async () => {
      tryAgain.click()
      tryAgain.click()
    })
    assert.equal(ui[list + 'Reads'], 2)
    assert.equal(tryAgain.getAttribute('aria-disabled'), 'true')
    assert.equal(document.activeElement, tryAgain)
    assert.match(find('.error-panel [role=status]').textContent, /Loading/)
    await click('.error-panel button')
    assert.equal(ui[list + 'Reads'], 2)
    await act(async () => delay.resolve())
    assert.equal(tryAgain.getAttribute('aria-disabled'), 'false')
    assert.match(find('[role=alert]').textContent, /Could not load/)
    assert.deepEqual(ui.errors, [])
    ui.offline = false
    await click('.error-panel button')
    assert.equal(find('[role=alert]'), null)
    assert.ok(find('tbody').textContent.includes(server.cn))
    assert.equal(document.activeElement, find('input[type="search"]'))
    assert.equal(ui[list + 'Reads'], 3)
    assert.deepEqual(ui.posts, [])
  })
}

test('a successful retry leaves focus alone if the user moved it during loading', async t => {
  t.mock.method(console, 'error', () => {})
  const ui = setup(t, [server])
  ui.offline = true
  await ui.render('/inventory')
  const delay = Promise.withResolvers()
  ui.inventoryDelay = delay.promise
  await click('.error-panel button')
  const heading = find('h1')
  heading.tabIndex = -1
  heading.focus()
  ui.offline = false
  await act(async () => delay.resolve())
  assert.equal(document.activeElement, heading)
  assert.ok(find('#search'))
})

test('rows with the same CN expose the full serial in each action and keep their targets distinct', async t => {
  const expiredCert = { ...server, id: 'expired', serial: '123', status: 'expired', not_after: '2025-02-01T00:00:00Z' }
  const ui = setup(t, [server, failed, expiredCert])
  await ui.render('/inventory')
  const [first, second, expired] = document.querySelectorAll('tbody tr')
  for (const [row, cert] of [[first, server], [second, failed]]) {
    assert.equal(row.querySelector('code').textContent, cert.serial)
    assert.equal(row.querySelector(details).getAttribute('aria-label'), `Details for ${cert.cn}, serial ${cert.serial}`)
    assert.equal(row.querySelector(revoke).getAttribute('aria-label'), `Revoke certificate for ${cert.cn}, serial ${cert.serial}`)
    const action = cert.key_delivery === 'failed' ? recovery : reissue
    assert.equal(row.querySelector('a').textContent, `${action} for ${cert.cn}, serial ${cert.serial}`)
    assert.equal(row.querySelector('a').getAttribute('href'), '/issue?renew=' + cert.id)
    const expires = row.querySelector('time')
    assert.equal(expires.dateTime, cert.not_after)
    assert.match(expires.lastElementChild.textContent, /\d{2}:\d{2} [AP]M/)
  }
  assert.equal(expired.querySelector(archive).getAttribute('aria-label'), `Archive certificate for ${server.cn}, serial 123`)
  await act(async () => second.querySelector(details).click())
  assert.equal(find('dialog code').textContent, failed.serial)
  await click('button[aria-label="Close dialog"]')
  await act(async () => second.querySelector(revoke).click())
  assert.ok(ui.prompt.includes(failed.serial))
  assert.deepEqual(ui.posts, [])
})

const longLegacyCN = 'long-label.'.repeat(20) + 'example.test'

test('renewal keeps its page title during Suspense and both certificate form reads', async t => {
  const ui = setup(t, [server], 'admin', 320)
  const route = Promise.withResolvers()
  const source = Promise.withResolvers()
  const settings = Promise.withResolvers()
  ui.searchDelay = route.promise
  ui.sourceDelay = source.promise
  ui.settingsDelay = settings.promise
  await ui.render('/issue?renew=source')
  assert.equal(find('header .title-row h1').textContent, 'Certificate')
  assert.match(find('[role=status]').textContent, /Loading certificate form/)

  await act(async () => {
    ui.searchDelay = null
    route.resolve()
  })
  const title = find('header .title-row h1')
  assert.equal(title.textContent, 'Certificate')
  assert.match(find('[role=status]').textContent, /Loading certificate to reissue/)
  assert.equal(find('form'), null)

  await act(async () => source.resolve())
  assert.equal(find('header .title-row h1'), title)
  assert.match(find('[role=status]').textContent, /Loading certificate defaults/)
  assert.equal(find('form'), null)

  await act(async () => settings.resolve())
  assert.equal(find('header .title-row h1'), title)
  assert.equal(title.textContent, reissue)
  assert.equal(find('#cn').value, server.cn)
  assert.deepEqual(ui.posts, [])
})

test('renewal keeps its neutral title and Inventory link after a delayed read error', async t => {
  const ui = setup(t, [server], 'admin', 320)
  const source = Promise.withResolvers()
  ui.sourceDelay = source.promise
  ui.sourceError = new Error('Offline')
  await ui.render('/issue?renew=source')
  const title = find('header .title-row h1')
  assert.equal(title.textContent, 'Certificate')
  assert.match(find('[role=status]').textContent, /Loading certificate to reissue/)

  await act(async () => source.resolve())
  assert.equal(find('header .title-row h1'), title)
  assert.equal(title.textContent, 'Certificate')
  const alert = find('[role=alert]')
  assert.match(alert.textContent, /Could not load the certificate to reissue/)
  assert.equal(alert.querySelector('a').getAttribute('href'), '/inventory')
  assert.equal(find('form'), null)
  assert.deepEqual(ui.posts, [])
})

test('opening navigation during a delayed reissue form load keeps focus there', async t => {
  const ui = setup(t, [failed], 'admin', 320)
  const settings = Promise.withResolvers()
  ui.settingsDelay = settings.promise
  await ui.render('/issue?renew=replacement')
  find('section button').focus()
  await continueToReissue()
  assert.match(find('[role=status]').textContent, /Loading certificate defaults/)

  const menu = find('button[aria-label="Open navigation"]')
  menu.focus()
  assert.equal(document.activeElement, menu)
  await act(async () => settings.resolve())
  assert.equal(find('#cn').value, failed.cn)
  assert.equal(document.activeElement, menu)
  assert.deepEqual(ui.posts, [])
})

test('server reissue shows full names and sends the unchanged legacy CN', async t => {
  const source = { ...server, cn: longLegacyCN, sans: [
    'long-alias.'.repeat(20) + 'example.test', 'another-alias.'.repeat(14) + 'example.test',
  ], key_type: 'ec-p384' }
  const ui = setup(t, [source])
  await ui.render('/inventory')
  const link = find('tbody a')
  assert.equal(link.getAttribute('href'), '/issue?renew=source')
  assert.equal(link.firstChild.textContent, reissue)
  link.focus()
  assert.equal(document.activeElement, link)
  await ui.render(link.getAttribute('href'))
  assert.equal(find('h1').textContent, reissue)
  assert.equal(find('button[type=submit]').textContent, reissue)
  assert.equal(find('#cn').value, source.cn)
  assert.equal(find('#sans').value, source.sans.join(', '))
  assert.equal(find('#cn').parentElement.dataset.value, source.cn)
  assert.equal(find('#sans').parentElement.dataset.value, source.sans.join(', '))
  assert.equal(find('#key_type').value, source.key_type)
  assert.equal(find('#key_type').selectedOptions[0].textContent, 'ECDSA P-384')
  assert.match(find('#key-type-help').textContent, /ECDSA P-384 is recommended/)
  assert.equal(find('#not_after_days').value, '30')
  assert.ok(document.body.textContent.includes(source.serial))
  assert.match(document.body.textContent, /new private key.*separate record.*not automatically revoked.*Install and test.*before revoking/)
  assert.deepEqual(ui.posts, [])
  ui.result = { certificate: { ...source, id: 'replacement', serial: '222', sans: [source.cn, ...source.sans] }, download: { filename: 'example.zip' } }
  await click('button[type=submit]')
  assert.equal(ui.posts.length, 1)
  assert.equal(ui.posts[0].path, '/api/certs/source/renew')
  assert.equal(ui.posts[0].body.cn, source.cn)
  assert.deepEqual(ui.posts[0].body.sans, [source.cn, ...source.sans])
  assert.equal(ui.posts[0].body.key_type, source.key_type)
  assert.match(find('section').textContent, /Replacement certificate issued.*Download Certificate Bundle.*Install and test.*before revoking/)
})

test('server reissue preserves an edit rejected with 400 and accepts a corrected common name', async t => {
  const ui = setup(t, [{ ...server, cn: longLegacyCN }])
  await ui.render('/issue?renew=source')
  const oversized = 'a'.repeat(65)
  const error = 'A common name can be at most 64 characters (this one is 65)'
  const editedCn = 'new.example.test'
  const editedSans = ['alias.example.test']
  ui.problem = { status: 400, data: { error } }
  await enterText('#cn', oversized)
  await enterText('#sans', editedSans.join(', '))
  await click('button[type=submit]')
  assert.deepEqual(ui.posts.map(post => post.body.cn), [oversized])
  assert.deepEqual(ui.errors, [error])
  assert.equal(find('[role=alert]'), null)
  assert.equal(find('#cn').value, oversized)
  assert.equal(find('#sans').value, editedSans.join(', '))
  assert.equal(find('button[type=submit]').disabled, false)

  await enterText('#cn', editedCn)
  assert.equal(find('#cn').parentElement.dataset.value, editedCn)
  ui.problem = null
  ui.result = { certificate: { ...server, id: 'replacement', serial: '222', cn: editedCn, sans: [editedCn, ...editedSans] }, download: { filename: 'example.zip' } }
  await click('button[type=submit]')
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/renew', '/api/certs/source/renew'])
  assert.equal(ui.posts[1].body.cn, editedCn)
  assert.deepEqual(ui.posts[1].body.sans, [editedCn, ...editedSans])
  assert.match(find('section').textContent, /Replacement certificate issued.*Download Certificate Bundle.*Install and test.*before revoking/)
})

for (const source of [server, failed]) {
  test(`Cancel returns to Inventory without submitting a ${source.key_delivery ?? 'working'} source`, async t => {
    const ui = setup(t, [source])
    await ui.render('/issue?renew=' + source.id)
    if (source.key_delivery === 'failed') await continueToReissue()
    const cancel = find('form a')
    assert.equal(cancel.textContent, 'Cancel')
    const follow = t.mock.fn(event => event.preventDefault())
    cancel.addEventListener('click', follow)
    await act(async () => cancel.click())
    assert.equal(follow.mock.callCount(), 1)
    assert.equal(cancel.getAttribute('href'), '/inventory')
    assert.deepEqual(ui.posts, [])
  })
}

for (const [scenario, route, useSuffix] of [
  ['reissue', '/issue?renew=source', true],
  ['first issuance', '/issue', false],
  ['first issuance with DNS suffix', '/issue', true],
]) {
  for (const [separator, newline, activation] of [
    ['LF', '\n', 'click'],
    ['CRLF', '\r\n', 'submit button'],
    ['U+0085', '\u0085', 'click'],
    ['U+2028', '\u2028', 'click'],
    ['U+2029', '\u2029', 'click'],
  ]) {
    test(`${scenario} preserves names with ${separator} and sends once via ${activation}`, async t => {
      const ui = setup(t, [server])
      ui.settings = { append_dns_suffix: useSuffix, default_dns_suffix: 'example.test' }
      await ui.render(route)
      const appendSuffix = route === '/issue' && useSuffix
      assert.equal(find('#cn-suffix')?.textContent, appendSuffix ? 'DNS suffix .example.test' : undefined)
      for (const selector of ['#cn', '#sans']) {
        const field = find(selector)
        // Textareas edit on Enter natively. Happy DOM does not simulate the key default.
        assert.equal(field.tagName, 'TEXTAREA')
        field.focus()
        for (const shiftKey of [false, true]) {
          const key = new window.KeyboardEvent('keydown', { key: 'Enter', shiftKey, bubbles: true, cancelable: true })
          await act(async () => field.dispatchEvent(key))
          assert.equal(key.defaultPrevented, false)
          assert.deepEqual(ui.posts, [])
        }
      }

      await enterText('#cn', ['first.example.test', 'second.example.test'].join(newline))
      await enterText('#sans', `first.example.test, extra.example.test${newline}second.example.test`)
      await click('button[type=submit]')
      assert.match(find('#cn-help').textContent, /one common name on a single line/)
      assert.deepEqual(ui.posts, [])
      assert.equal(document.activeElement, find('#cn'))

      await enterText('#cn', appendSuffix ? 'main.' : 'main.example.test')
      ui.result = { certificate: { ...server, id: 'next', serial: '222' }, download: { filename: 'example.zip' } }
      const submit = find('button[type=submit]')
      if (activation === 'click') await click('button[type=submit]')
      else {
        // Exercise the native submitter path used by keyboard activation.
        submit.focus()
        await act(async () => submit.form.requestSubmit(submit))
      }
      const endpoint = route === '/issue' ? '/api/certs/issue' : '/api/certs/source/renew'
      assert.deepEqual(ui.posts.map(post => post.path), [endpoint])
      assert.equal(ui.posts[0].body.cn, 'main.example.test')
      assert.deepEqual(ui.posts[0].body.sans, ['main.example.test', 'first.example.test', 'extra.example.test', 'second.example.test'])
    })
  }
}

for (const [entered, expected, showSuffix, configuredSuffix = 'example.test'] of [
  ['new.', 'new.example.test', true],
  ['new.example.test', 'new.example.test', false],
  ['New.Example.Test.', 'New.Example.Test', false],
  ['example.test', 'example.test', false],
  ['example.test.', 'example.test', false],
  ['EXAMPLE.Test.', 'EXAMPLE.Test', false, '.example.test.'],
  ['myexample.test', 'myexample.test.example.test', true],
  ['new', 'new.example.test', true, ' .example.test. '],
]) {
  test(`first issuance previews and sends ${expected} for ${entered}`, async t => {
    const ui = setup(t, [], 'admin', 320)
    ui.settings = { append_dns_suffix: true, default_dns_suffix: configuredSuffix }
    await ui.render('/issue')
    await enterText('#cn', entered)
    assert.equal(find('#cn-help code').textContent, expected)
    assert.ok(find('#cn').getAttribute('aria-describedby').split(' ').includes('cn-help'))
    assert.equal(find('#cn-suffix')?.textContent, showSuffix ? 'DNS suffix .example.test' : undefined)
    assert.equal(find('#cn').getAttribute('aria-describedby').split(' ').includes('cn-suffix'), showSuffix)
    assert.deepEqual(ui.posts, [])

    await enterText('#sans', 'alias.example.test')
    ui.result = { certificate: { ...server, cn: expected }, download: { filename: 'example.zip' } }
    await click('button[type=submit]')
    assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/issue'])
    assert.equal(ui.posts[0].body.cn, expected)
    assert.deepEqual(ui.posts[0].body.sans, [expected, 'alias.example.test'])
  })
}

test('first issuance with automatic suffixing rejects a common name made only of dots', async t => {
  const ui = setup(t, [])
  ui.settings = { append_dns_suffix: true, default_dns_suffix: 'example.test' }
  await ui.render('/issue')
  for (const dots of ['.', ' ... ']) {
    await enterText('#cn', dots)
    assert.equal(find('#cn-help code'), null)
    await click('button[type=submit]')
    assert.match(find('#cn-help').textContent, /more than just dots/)
    assert.deepEqual(ui.posts, [])
  }
})

test('certificate instructions use the result headings and distinguish the Inventory status from API codes', () => {
  const docs = readFileSync(new URL('../../docs/certificates.md', import.meta.url), 'utf8')
  assert.match(docs, /^### Key bundle unavailable\n\n\*\*Key delivery failed\*\*[^\n]*\*\*Inventory\*\*[^\n]*`delivery_failed`/m)
  assert.match(docs, /^### Certificate could not be saved to Inventory\n\n[^\n]*`inventory_failed`/m)
  const original = docs.split('\n### Original certificate\n')[1]?.split(/\n#{1,3} /)[0] ?? ''
  assert.match(original, /serial is missing.*?CA administrator.*?identify the original.*?Step CA.*?verify the serial.*?revok\w*.*?step CLI/is)
})

test('client-managed keys use a fresh CSR and cannot submit the server form', async t => {
  const ui = setup(t, [csr])
  await ui.render('/inventory')
  assert.equal(find('tbody a').getAttribute('href'), '/sign-csr')
  assert.match(find('tbody a').textContent, /Sign a fresh CSR/)
  await ui.render('/issue?renew=device')
  assert.match(find('[role=alert]').textContent, /fresh CSR/)
  assert.equal(find('form'), null)
  assert.deepEqual(ui.posts, [])
})

for (const [scenario, route, editedName, expected] of [
  ['unchanged legacy renewal', '/issue?renew=source', undefined, ' legacy.example.test '],
  ['edited renewal', '/issue?renew=source', '  legacy.example.test  ', 'legacy.example.test'],
  ['new issue', '/issue', ' new.example.test ', 'new.example.test'],
]) {
  test(`${scenario} sends the expected common name and SANs`, async t => {
    const source = { ...server, cn: ' legacy.example.test ' }
    const ui = setup(t, [source])
    await ui.render(route)
    if (editedName === undefined) assert.equal(find('#cn').value, source.cn)
    else await enterText('#cn', editedName)
    await enterText('#sans', 'alias.example.test')
    ui.result = { certificate: { ...server, id: 'next', serial: '222' }, download: { filename: 'example.zip' } }
    await click('button[type=submit]')
    assert.deepEqual(ui.posts.map(post => post.path), [route === '/issue' ? '/api/certs/issue' : '/api/certs/source/renew'])
    assert.equal(ui.posts[0].body.cn, expected)
    assert.deepEqual(ui.posts[0].body.sans, [expected, 'alias.example.test'])
  })
}

for (const route of ['/issue', '/issue?renew=source']) {
  test(`${route} requires a nonblank common name`, async t => {
    const ui = setup(t, [server])
    await ui.render(route)
    for (const empty of ['', ' \t\r\n ']) {
      await enterText('#cn', empty)
      await click('button[type=submit]')
      assert.match(find('#cn-help').textContent, /Common Name is required|Enter one common name/)
      assert.deepEqual(ui.posts, [])
    }
  })
}

test('renewal preserves a comma in the unchanged legacy CN but rejects a changed CN with a comma', async t => {
  const source = { ...server, cn: 'Service, Production' }
  const ui = setup(t, [source])
  await ui.render('/issue?renew=source')
  assert.equal(find('#cn').value, source.cn)
  await enterText('#cn', 'Service, Staging')
  await click('button[type=submit]')
  assert.match(find('#cn-help').textContent, /one common name/)
  assert.deepEqual(ui.posts, [])

  await enterText('#cn', source.cn)
  ui.result = { certificate: source, download: { filename: 'example.zip' } }
  await click('button[type=submit]')
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/renew'])
  assert.equal(ui.posts[0].body.cn, source.cn)
})

for (const [route, cn] of [['/issue', 'first.example.test, second.example.test'], ['/issue?renew=source', 'Service\nProduction']]) {
  test(`${route} rejects multiple names in the common name field`, async t => {
    const ui = setup(t, [{ ...server, cn }])
    await ui.render(route)
    if (route === '/issue') await enterText('#cn', cn)
    await click('button[type=submit]')
    assert.match(find('#cn-help').textContent, /one common name on a single line/)
    assert.deepEqual(ui.posts, [])
  })
}

test('a failed source offers recovery from Inventory before allowing explicit reissue', async t => {
  const ui = setup(t, [failed])
  await ui.render('/inventory')
  assert.ok(find('tbody').textContent.includes(failed.serial))
  const link = find('tbody a')
  assert.equal(link.firstChild.textContent, recovery)
  const href = link.getAttribute('href')
  assert.equal(href, '/issue?renew=replacement')
  await ui.render(href)
  assert.equal(find('h1').textContent, recovery)
  assert.equal(find('form'), null)
  assert.equal(find('section code').textContent, failed.serial)
  assert.match(find('section').textContent, /Recommended recovery.*Revoke the original serial promptly in Inventory.*After revocation, open Issue Certificate/)
  assert.match(find('section').textContent, /original can remain active until you revoke it separately/)
  assert.equal(find('section a').getAttribute('href'), '/inventory')
  await continueToReissue()
  assert.deepEqual(ui.posts, [])
  assert.equal(find('button[type=submit]').disabled, false)
  assert.equal(document.activeElement.textContent, failed.cn)
  assert.match(document.body.textContent, /9876543210.*not automatically revoked.*key delivery failed.*Revoke the original serial promptly in Inventory/)
  assert.equal(find('.panel a').getAttribute('href'), '/inventory')
  assert.doesNotMatch(document.body.textContent, /Install and test/)
  ui.result = { certificate: { ...server, id: 'next', serial: '222' }, download: { filename: 'example.zip' } }
  await click('button[type=submit]')
  assert.match(find('section').textContent, /Revoke the original serial promptly in Inventory/)
  assert.doesNotMatch(document.body.textContent, /Install and test|Leave it in place|before trying again/)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/replacement/renew'])
  assert.equal(ui.prompt, undefined)
})

const noSerial = { ...server, key_delivery: 'failed', serial: '' }

test('direct entry and changing the source require a fresh recovery decision', async t => {
  const ui = setup(t, [failed, noSerial])
  await ui.render('/issue?renew=replacement')
  assert.equal(find('form'), null)
  const leave = find('section a')
  assert.equal(leave.getAttribute('href'), '/inventory')
  const follow = t.mock.fn(event => event.preventDefault())
  leave.addEventListener('click', follow)
  await act(async () => leave.click())
  assert.equal(follow.mock.callCount(), 1)
  await ui.render(leave.getAttribute('href'))
  await ui.render('/issue?renew=replacement')
  assert.equal(find('form'), null)
  await continueToReissue()
  assert.ok(find('form'))
  await ui.render('/issue?renew=source', { reusePage: true })
  assert.equal(find('form'), null)
  assert.equal(find('section code').textContent, 'Unavailable')
  assert.match(find('section').textContent, /Find the original serial in Step CA and use the step CLI to revoke it promptly/)
  await ui.render('/issue?renew=replacement', { reusePage: true })
  assert.equal(find('form'), null)
  assert.equal(find('section code').textContent, failed.serial)
  assert.deepEqual(ui.posts, [])
})

test('a failed source without a serial tells viewers to contact an administrator', async t => {
  const ui = setup(t, [noSerial], 'viewer')
  await ui.render('/inventory')
  assert.equal(find('tbody a'), null)
  assert.equal(find(revoke), null)
  assert.match(find('tbody').textContent, /Serial number Unavailable/)
  await click(details)
  assert.equal(find('dialog code').textContent, 'Unavailable')
  for (const view of [find('tbody'), find('dialog')]) {
    assert.match(view.textContent, /Contact an administrator to identify the certificate/)
    assert.doesNotMatch(view.textContent, /step CLI/)
  }
})

test('successful reissue from a failed source without a serial keeps CLI advice without a retry prompt', async t => {
  const ui = setup(t, [noSerial])
  await ui.render('/issue?renew=source')
  await continueToReissue()
  ui.result = { certificate: { ...server, id: 'replacement', serial: '222' }, download: { filename: 'example.zip' } }
  await click('button[type=submit]')
  assert.match(find('section').textContent, /Find the original serial in Step CA and use the step CLI to revoke it/)
  assert.doesNotMatch(document.body.textContent, /before trying again|Leave it in place/)
})

const problems = [
  { status: 500, data: { code: 'delivery_failed', certificate: failed,
    error: 'The CA issued the certificate, but Step UI could not prepare the private key bundle. Revoke this serial in Inventory before trying again.' } },
  { status: 504, data: { code: 'delivery_failed', certificate: failed, error: 'Bundle preparation timed out.' } },
  { status: 500, data: { code: 'inventory_failed', serial: failed.serial,
    error: 'The CA issued the certificate, but Step UI could not save it in Inventory. Revoke this serial at the CA.' } },
]

for (const response of problems) {
  const problem = response.data
  for (const source of [server, { ...server, key_delivery: 'failed' }, noSerial]) {
    const original = !source.serial ? 'missing serial' : source.key_delivery === 'failed' ? 'failed key delivery' : 'working key'
    test(`${response.status} ${problem.code} after reissue from a source with ${original}`, async t => {
      const ui = setup(t, [source])
      await ui.render('/issue?renew=source')
      if (!source.serial) assert.match(document.body.textContent, /Original serialUnavailable.*step CLI.*After revocation, open Issue Certificate/)
      if (source.key_delivery === 'failed') await continueToReissue()
      const recorded = problem.code === 'delivery_failed'
      ui.problem = response
      await click('button[type=submit]')
      const alert = find('[role=alert]')
      assert.equal(document.activeElement, alert)
      assert.equal(alert.querySelector('h2').textContent, recorded ? 'Key bundle unavailable' : 'Certificate could not be saved to Inventory')
      const [replacement, originalResult] = alert.querySelectorAll('h3')
      assert.equal(replacement.textContent, 'Replacement')
      assert.equal(originalResult.textContent, 'Original')
      assert.equal(replacement.parentElement.querySelector('code').textContent, failed.serial)
      assert.equal(originalResult.parentElement.querySelector('code').textContent, source.serial || 'Unavailable')
      const explanation = problem.error.split(' Revoke this serial')[0]
      assert.ok(replacement.parentElement.textContent.includes(explanation))
      const location = recorded ? 'in Inventory' : 'directly at the CA'
      assert.deepEqual(replacement.parentElement.textContent.match(/Revoke this serial/g), ['Revoke this serial'])
      assert.ok(replacement.parentElement.textContent.includes(`Revoke this serial ${location} before retrying.`))
      assert.equal(replacement.parentElement.querySelector('a')?.getAttribute('href'), recorded ? '/inventory' : undefined)
      assert.doesNotMatch(document.body.textContent, /Install and test/)
      if (source.key_delivery === 'failed') {
        assert.doesNotMatch(document.body.textContent, /Leave it in place/)
        if (source.serial) {
          assert.match(originalResult.parentElement.textContent, /Key delivery failed.*Revoke the original serial promptly in Inventory/)
        } else {
          assert.match(originalResult.parentElement.textContent, /Unavailable.*Key delivery failed.*Find the original serial in Step CA and use the step CLI/)
          assert.doesNotMatch(originalResult.parentElement.textContent, /Revoke the original serial/)
        }
      } else {
        assert.match(originalResult.parentElement.textContent, /original is unchanged. Leave it in place/)
        assert.doesNotMatch(document.body.textContent, /revoke the original/i)
      }
      assert.deepEqual(ui.posts.map(p => p.path), ['/api/certs/source/renew'])
    })
  }
}

for (const code of ['delivery_failed', 'inventory_failed']) {
  for (const renew of [false, true]) {
    const certificate = renew ? 'replacement' : 'issued certificate'
    test(`${code} with no serial tells the operator how to identify the ${certificate}`, async t => {
      const ui = setup(t, [server])
      const error = 'Certificate issued. The test service lost the serial.'
      ui.problem = { status: 500, data: { code, error } }
      await ui.render(renew ? '/issue?renew=source' : '/issue')
      if (!renew) await enterText('#cn', 'new.example.test')
      await click('button[type=submit]')
      const alert = find('[role=alert]')
      assert.equal(document.activeElement, alert)
      const heading = alert.querySelector('h3')
      assert.equal(heading.textContent.toLowerCase(), certificate)
      const result = heading.parentElement
      assert.equal(result.querySelector('code').textContent, 'Unavailable')
      assert.ok(result.textContent.includes(error))
      if (code === 'delivery_failed') {
        assert.equal(result.querySelector('a').getAttribute('href'), '/inventory')
        assert.match(result.textContent, /Confirm the new serial in Inventory before revoking it there. If you cannot confirm it there, ask a CA administrator/)
      } else {
        assert.equal(result.querySelector('a'), null)
        assert.doesNotMatch(result.textContent, /Confirm the new serial in Inventory/)
      }
      assert.ok(result.textContent.includes(`identify the ${certificate} in the Step CA that issued it. Verify the serial before revoking it with the step CLI.`))
      assert.doesNotMatch(result.textContent, /Revoke this serial/)
      assert.equal(find('button[type=submit]').disabled, false)
      assert.deepEqual(ui.posts.map(post => post.path), [renew ? '/api/certs/source/renew' : '/api/certs/issue'])
    })
  }
}

for (const [code, cause, instruction] of [
  ['delivery_failed', 'Bundle preparation timed out. Revoke operation unavailable. Contact the CA administrator', 'Revoke this serial in Inventory before trying again!'],
  ['inventory_failed', 'Inventory write failed', 'Revoke this serial at the CA'],
]) {
  const examples = ['. ', ': ', '; ', ' – '].map(separator => ({
    layout: `"${separator.trim()}" before recovery`,
    error: `${cause}${separator}${instruction}`,
    expectedCause: separator === '. ' ? `${cause}.` : cause,
  }))
  const followingCause = code === 'inventory_failed' ? 'inventory transaction failed.' : `${cause}.`
  for (const separator of ['; ', ' — ', ' – ', ' - ']) {
    examples.push({
      layout: `recovery before "${separator.trim()}" and the cause`,
      error: `${instruction.replace(/!$/, '')}${separator}${followingCause}`,
      expectedCause: followingCause,
    })
  }
  for (const serial of [failed.serial, '']) {
    for (const { layout, error, expectedCause } of examples) {
      test(`${code} with ${layout} shows one instruction ${serial ? 'for the serial' : 'for finding the serial'}`, async t => {
        const ui = setup(t, [server])
        ui.problem = { status: 500, data: { code, serial, error } }
        await ui.render('/issue?renew=source')
        await click('button[type=submit]')

        const result = find('[role=alert] h3').parentElement
        assert.equal(result.querySelector('code').textContent, serial || 'Unavailable')
        assert.ok([...result.querySelectorAll('p')].some(paragraph => paragraph.textContent === expectedCause))
        const recorded = code === 'delivery_failed'
        const expected = serial
          ? recorded ? 'Revoke this serial in Inventory before retrying.' : 'Revoke this serial directly at the CA before retrying.'
          : recorded
            ? 'Confirm the new serial in Inventory before revoking it there. If you cannot confirm it there, ask a CA administrator'
            : 'Ask a CA administrator to identify the replacement'
        assert.ok(result.lastElementChild.textContent.startsWith(expected))
        assert.equal(result.textContent.split(expected).length, 2)
        assert.equal(result.textContent.includes(instruction), false)
        assert.equal(result.textContent.match(/Revoke this serial/g)?.length ?? 0, serial ? 1 : 0)
        assert.equal(result.querySelector('a')?.getAttribute('href'), recorded ? '/inventory' : undefined)
        assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/renew'])
      })
    }
  }
}

test('an outage keeps the API error and tells the operator to check Inventory', async t => {
  const ui = setup(t, [server])
  ui.problem = { status: 503, data: { error: 'The test service did not respond.' } }
  await ui.render('/issue?renew=source')
  await click('button[type=submit]')
  const alert = find('[role=alert]')
  assert.equal(document.activeElement, alert)
  assert.match(alert.textContent, /Unable to confirm issuance.*The test service did not respond.*Check Inventory before trying again/)
  assert.equal(alert.querySelector('a').getAttribute('href'), '/inventory')
  assertUnconfirmedGuidance(alert, true)
  assert.equal(ui.inventoryReads, 0)
  assert.equal(ui.posts.length, 1)
})

function assertUnconfirmedGuidance(alert, renewal) {
  const text = alert.textContent
  assert.equal(alert.querySelectorAll('a[href="/inventory"]').length, 1)
  assert.deepEqual(text.match(/Check Inventory before trying again/g), ['Check Inventory before trying again'])
  assert.deepEqual(text.match(/ask a CA administrator/g), ['ask a CA administrator'])
  assert.match(text, /Check Inventory before trying again.*If the Inventory result is missing or unclear, ask a CA administrator to check whether the CA issued a certificate for this request before retrying/s)
  assert.match(text, /If it did and you have no bundle, verify and revoke the new serial/)
  assert.equal(text.includes('Leave a working original in place.'), renewal)
}

for (const renew of [false, true]) {
  for (const [data, heading] of [
    [{ error: 'Operation canceled' }, 'Unable to confirm issuance'],
    [problems[0].data, 'Key bundle unavailable'],
    [problems.at(-1).data, 'Certificate could not be saved to Inventory'],
  ]) {
    test(`${renew ? 'reissue' : 'first issuance'} with 408 ${data.code ?? 'without a code'} shows one focused result`, async t => {
      const ui = setup(t, [server])
      ui.problem = { status: 408, data }
      await ui.render(renew ? '/issue?renew=source' : '/issue')
      if (!renew) await enterText('#cn', 'new.example.test')
      await click('button[type=submit]')

      const alert = find('[role=alert]')
      assert.equal(document.activeElement, alert)
      assert.equal(document.querySelectorAll('[role=alert]').length, 1)
      assert.equal(alert.querySelector('h2').textContent, heading)
      if (data.code) {
        assert.equal(alert.querySelector('code').textContent, failed.serial)
        const recovery = data.code === 'delivery_failed' ? 'in Inventory' : 'directly at the CA'
        assert.ok(alert.textContent.includes(`Revoke this serial ${recovery} before retrying.`))
        assert.deepEqual(alert.textContent.match(/Revoke this serial/g), ['Revoke this serial'])
        assert.doesNotMatch(alert.textContent, /Check Inventory before trying again/)
      } else {
        assert.match(alert.textContent, /Operation canceled/)
        assertUnconfirmedGuidance(alert, renew)
      }

      assert.deepEqual(ui.errors, [])
      assert.deepEqual(ui.successes, [])
      assert.equal(ui.inventoryReads, 0)
      assert.equal(find('button[type=submit]').disabled, false)
      assert.deepEqual(ui.posts.map(post => post.path), [renew ? '/api/certs/source/renew' : '/api/certs/issue'])
    })
  }
}

for (const [scenario, response, detail] of [
  ['network error', null, ''],
  ['503 without a message', { status: 503, data: {} }, ''],
  ['502 with a server message', { status: 502, data: { error: 'The test issuer dropped the response.' } }, 'The test issuer dropped the response.'],
  ['502 with its own recovery advice', { status: 502, data: 'The test issuer dropped the response. Check Inventory before trying again.' }, 'The test issuer dropped the response.'],
]) {
  test(`first issuance with ${scenario} shows a single Inventory instruction`, async t => {
    const ui = setup(t, [])
    ui.networkFailure = !response
    ui.problem = response
    await ui.render('/issue')
    await enterText('#cn', 'new.example.test')
    await click('button[type=submit]')
    const alert = find('[role=alert]')
    assert.equal(document.activeElement, alert)
    assert.equal(alert.querySelector('h2').textContent, 'Unable to confirm issuance')
    assert.equal(alert.querySelector('a').getAttribute('href'), '/inventory')
    assertUnconfirmedGuidance(alert, false)
    if (detail) assert.ok(alert.textContent.includes(detail))
    assert.doesNotMatch(alert.textContent, /Original|Replacement/)
    assert.equal(find('#cn').value, 'new.example.test')
    assert.equal(find('button[type=submit]').disabled, false)
    assert.deepEqual(ui.errors, [])
    assert.equal(ui.inventoryReads, 0)
    assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/issue'])
  })
}

test('first issuance with an ordinary 4xx still shows the server error on the form', async t => {
  const ui = setup(t, [])
  ui.problem = { status: 422, data: { error: 'The requested name is not allowed.' } }
  await ui.render('/issue')
  await enterText('#cn', 'new.example.test')
  await click('button[type=submit]')
  assert.deepEqual(ui.errors, ['The requested name is not allowed.'])
  assert.equal(find('[role=alert]'), null)
  assert.equal(find('#cn').value, 'new.example.test')
  assert.equal(find('button[type=submit]').disabled, false)
})

test('an outage still identifies a failed original that needs separate revocation', async t => {
  const ui = setup(t, [failed])
  ui.problem = { status: 502, data: { error: 'Issuance was not confirmed. Check Inventory before trying again.' } }
  await ui.render('/issue?renew=replacement')
  await continueToReissue()
  await click('button[type=submit]')
  const alert = find('[role=alert]')
  assert.equal(document.activeElement, alert)
  assert.equal(alert.querySelector('code').textContent, failed.serial)
  assert.match(alert.textContent, /Unable to confirm issuance.*Check Inventory before trying again.*Original.*Key delivery failed.*Revoke the original serial promptly in Inventory/)
  assert.equal(alert.querySelectorAll('a[href="/inventory"]').length, 1)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/replacement/renew'])
})

test('following a delivery error back to Inventory preserves the working original and shows the new serial', async t => {
  const ui = setup(t, [server])
  await ui.render('/issue?renew=source')
  ui.problem = problems[0]
  await click('button[type=submit]')
  const alert = find('[role=alert]')
  assert.match(alert.textContent, /The original is unchanged. Leave it in place./)
  const link = alert.querySelector('a')
  assert.equal(link.getAttribute('href'), '/inventory')
  // The fake API supplies the issued record on the next read.
  ui.certificates = [server, failed]
  await ui.render(link.getAttribute('href'))
  const [original, replacement] = document.querySelectorAll('tbody tr')
  assert.equal(original.querySelector('code').textContent, server.serial)
  assert.equal(original.querySelector('[data-label="Status"]').textContent, 'Active')
  assert.equal(replacement.querySelector('code').textContent, failed.serial)
  assert.match(replacement.querySelector('[data-label="Status"]').textContent, /Key delivery failed/)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/renew'])
})

for (const error of [
  'Issuance was not confirmed. Check Inventory before trying again.',
  'The test issuer dropped the response. Check Inventory before trying again.',
]) {
  test(`an outage renders one linked recovery instruction for “${error}”`, async t => {
    const ui = setup(t, [server])
    ui.problem = { status: 502, data: { error } }
    await ui.render('/issue?renew=source')
    await click('button[type=submit]')
    const alert = find('[role=alert]')
    assert.equal(document.activeElement, alert)
    assert.equal(alert.querySelector('h2').textContent, 'Unable to confirm issuance')
    assertUnconfirmedGuidance(alert, true)
    assert.equal(alert.querySelector('a').getAttribute('href'), '/inventory')
    assert.equal(alert.querySelector('a').textContent, 'Inventory')
    if (error.startsWith('The test issuer')) assert.ok(alert.textContent.includes(error))
  })
}

test('a delivery failure leaves the reissue form available for another attempt', async t => {
  const ui = setup(t, [server])
  ui.problem = problems[0]
  await ui.render('/issue?renew=source')
  await click('button[type=submit]')
  assert.match(find('[role=alert]').textContent, /Key bundle unavailable/)
  assert.equal(find('button[type=submit]').disabled, false)
  ui.problem = null
  ui.result = { certificate: { ...server, id: 'replacement', serial: '222' }, download: { filename: 'example.zip' } }
  await click('button[type=submit]')
  assert.equal(find('[role=alert]'), null)
  assert.match(find('section').textContent, /Replacement certificate issued/)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/renew', '/api/certs/source/renew'])
})

test('revocation confirms the serial and client behavior, preserves CA errors and refreshes on success', async t => {
  t.mock.method(console, 'error', () => {})
  const ui = setup(t, [server])
  await ui.render('/inventory')
  const action = find(revoke)
  assert.equal(action.textContent, 'Revoke')
  action.focus()
  await click(revoke)
  assert.ok(ui.prompt.includes(`${server.cn} in Step CA?\nSerial number\n${server.serial}`))
  assert.match(ui.prompt, /If Step CA accepts.*blocks renewal.*Clients may still accept.*whether and when they check for revocation/s)
  assert.deepEqual(ui.posts, [])
  assert.equal(document.activeElement, action)
  ui.approve = true
  ui.problem = { status: 502, data: { error: 'CA revocation failed' } }
  await click(revoke)
  assert.deepEqual(ui.errors, ['CA revocation failed'])
  assert.deepEqual(ui.successes, [])
  assert.equal(find('.error-panel'), null)
  assert.equal(find(archive), null)
  assert.equal(document.activeElement, action)
  ui.problem = null
  ui.certificates = [{ ...server, status: 'revoked' }]
  await click(revoke)
  assert.deepEqual(ui.posts.map(p => p.path), ['/api/certs/source/revoke', '/api/certs/source/revoke'])
  assert.equal(find(revoke), null)
  assert.ok(find(archive))
  assert.equal(ui.successes.length, 1)
  assert.equal(document.activeElement, find(details))
})

test('revoking a failed source returns focus from Details to the Active filter and directs the operator to Issue Certificate', async t => {
  const ui = setup(t, [failed])
  await ui.render('/inventory')
  assert.match(find('tbody').textContent, /Revoke this serial promptly.*Review recovery options/)
  assert.ok(find('tbody a').getAttribute('href').endsWith('renew=replacement'))
  ui.certificates = [{ ...failed, status: 'revoked' }]
  ui.approve = true
  const filter = find('#status')
  const delay = Promise.withResolvers()
  ui.inventoryDelay = delay.promise
  await act(async () => {
    filter.value = 'active'
    filter.dispatchEvent(new window.Event('change', { bubbles: true }))
  })
  find(revoke).focus()
  await click(revoke)
  assert.equal(ui.inventoryReads, 2)
  const previous = find(details)
  previous.focus()
  assert.equal(document.activeElement, previous)
  await act(async () => delay.resolve())
  assert.equal(find('tbody a'), null)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/replacement/revoke'])
  assert.match(ui.successes[0], /Certificate revoked.*Issue Certificate/)
  assert.equal(find(details), null)
  assert.equal(document.activeElement, filter)
})

test('Revoke returns focus to the filter when Details was remounted during the read', async t => {
  const ui = setup(t, [failed])
  await ui.render('/inventory')
  const filter = find('#status')
  const selectStatus = value => act(async () => {
    filter.value = value
    filter.dispatchEvent(new window.Event('change', { bubbles: true }))
  })
  await selectStatus('active')
  const previous = find(details)
  const delay = Promise.withResolvers()
  ui.inventoryDelay = delay.promise
  ui.approve = true
  find(revoke).focus()
  await click(revoke)
  assert.equal(ui.inventoryReads, 2)

  await selectStatus('revoked')
  assert.equal(find(details), null)
  await selectStatus('active')
  const remounted = find(details)
  assert.notEqual(remounted, previous)
  remounted.focus()
  assert.equal(document.activeElement, remounted)

  ui.certificates = [{ ...failed, status: 'revoked' }]
  await act(async () => delay.resolve())
  assert.equal(find(details), null)
  assert.equal(document.activeElement, filter)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/replacement/revoke'])
})

for (const [target, focusSelector, outcome] of [
  ['the same row’s renewal link', 'tbody tr:first-child a', 'details'],
  ['Details that remains in the same row', '#inventory-details-source', 'unchanged'],
  ['a different row’s Details', '#inventory-details-replacement', 'unchanged'],
]) {
  test(`Revoke handles focus moved to ${target} during refresh`, async t => {
    const ui = setup(t, [server, failed])
    await ui.render('/inventory')
    const delay = Promise.withResolvers()
    ui.inventoryDelay = delay.promise
    ui.approve = true
    const action = find(revoke)
    action.focus()
    await click(revoke)
    assert.equal(ui.inventoryReads, 2)
    const previous = find(focusSelector)
    previous.focus()
    assert.equal(document.activeElement, previous)
    ui.certificates = [{ ...server, status: 'revoked' }, failed]
    await act(async () => delay.resolve())
    assert.equal(document.activeElement, outcome === 'details' ? find('#inventory-details-source') : previous)
    assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/revoke'])
  })
}

test('a 409 for a known serial reports the API error and leaves the record active', async t => {
  t.mock.method(console, 'error', () => {})
  const ui = setup(t, [server])
  await ui.render('/inventory')
  const error = 'Step CA did not accept revocation for this serial.'
  ui.problem = { status: 409, data: { error } }
  ui.approve = true
  const action = find(revoke)
  action.focus()
  await click(revoke)
  assert.deepEqual(ui.posts.map(p => p.path), ['/api/certs/source/revoke'])
  assert.deepEqual(ui.errors, [error])
  assert.deepEqual(ui.successes, [])
  assert.ok(find(revoke))
  assert.equal(find('tbody td[data-label="Status"]').textContent, 'Active')
  assert.equal(find(archive), null)
  assert.equal(document.activeElement, action)
})

for (const source of [{ ...server, serial: '' }, noSerial]) {
  test(`missing serial with ${source.key_delivery ?? 'no'} delivery error offers guidance without confirmation or writes`, async t => {
    const ui = setup(t, [source])
    await ui.render('/inventory')
    const row = find('tbody tr')
    assert.match(row.textContent, /Serial number Unavailable/)
    assert.equal(row.textContent.match(/step CLI/g)?.length, 1)
    assert.match(row.textContent, source.key_delivery === 'failed'
      ? /Find the serial in Step CA and use the step CLI to revoke this certificate promptly/
      : /Revocation needs a serial number.*Identify the certificate in Step CA and use its serial with the step CLI/)
    assert.equal(find(revoke), null)
    assert.equal(find('tbody a').getAttribute('href'), '/issue?renew=source')
    await click(details)
    assert.equal(find('dialog code').textContent, 'Unavailable')
    await click('[aria-label="Close dialog"]')
    assert.equal(ui.prompt, undefined)
    assert.deepEqual(ui.posts, [])
  })
}

for (const serial of [server.serial, '']) {
  test(`archive and restore confirm ${serial ? 'the full serial' : 'an unavailable serial'} and restore focus after success`, async t => {
    t.mock.method(console, 'error', () => {})
    const expired = { ...server, serial, status: 'expired', not_after: '2025-02-01T00:00:00Z' }
    const ui = setup(t, [expired])
    const actions = [
      { page: '/inventory', selector: archive, record: expired, operation: 'archive', effects: /hides.*Inventory.*expiry reminders.*does not revoke.*restore/ },
      { page: '/archive', selector: 'tbody button', record: { ...expired, archived_at: '2025-03-01T00:00:00Z' }, operation: 'restore', effects: /Restore.*inventory.*reverse its revocation/s },
    ]
    for (const { page, selector, record, operation, effects } of actions) {
      ui.certificates = [record]
      ui.approve = false
      await ui.render(page)
      const action = find(selector)
      const writesBefore = ui.posts.length
      const path = '/api/certs/source/' + operation
      if (operation === 'archive') {
        assert.equal(find('tbody a'), null)
        assert.equal(find(revoke), null)
      } else {
        assert.equal(action.textContent, `Restore ${record.cn}, ${serial ? `serial ${serial}` : 'serial unavailable'}`)
        assert.equal(find(archive), null)
      }
      action.focus()
      assert.equal(document.activeElement, action)
      await click(selector)
      assert.ok(ui.prompt.includes(`\nSerial number\n${serial || 'Unavailable'}\n\n`))
      assert.match(ui.prompt, effects)
      assert.equal(ui.posts.length, writesBefore)
      assert.equal(document.activeElement, action)

      ui.approve = true
      ui.problem = { status: 409, data: { error: 'Record could not be moved.' } }
      await click(selector)
      assert.equal(ui.posts.at(-1).path, path)
      assert.equal(ui.errors.at(-1), 'Record could not be moved.')
      assert.equal(find('.error-panel'), null)
      assert.equal(document.activeElement, action)
      ui.problem = null
      ui.certificates = []
      await click(selector)
      assert.deepEqual(ui.posts.slice(writesBefore).map(p => p.path), [path, path])
      assert.equal(find(selector), null)
      assert.equal(document.activeElement, find('input[type="search"]'))
      assert.match(document.body.textContent, operation === 'archive' ? /No records in Inventory/ : /No archived certificates/)
    }
  })
}

for (const [list, operation, otherRow] of [
  ['inventory', 'archive', false],
  ['archive', 'restore', false],
  ['archive', 'restore', true],
]) {
  test(`${operation} ${otherRow ? 'preserves focus on Download in another row' : 'returns focus to search after moving within the removed row'}`, async t => {
    const record = {
      ...server, status: 'revoked', archived_at: '2025-03-01T00:00:00Z', has_retained_certificate: true,
    }
    const remaining = { ...record, id: 'remaining', serial: '234' }
    const ui = setup(t, otherRow ? [record, remaining] : [record])
    await ui.render('/' + list)
    const delay = Promise.withResolvers()
    ui[list + 'Delay'] = delay.promise
    ui.approve = true
    const rowButtons = [...document.querySelectorAll('tbody tr:first-child button')]
    const action = operation === 'archive' ? find(archive) : rowButtons.find(button => button.textContent.startsWith('Restore '))
    const downloadRow = otherRow ? [...document.querySelectorAll('tbody tr:last-child button')] : rowButtons
    const previous = operation === 'archive' ? find(details) : downloadRow.find(button => button.textContent === 'Download certificate')
    action.focus()
    await act(async () => action.click())
    assert.equal(ui[list + 'Reads'], 2)
    previous.focus()
    assert.equal(document.activeElement, previous)
    ui.certificates = otherRow ? [remaining] : []
    await act(async () => delay.resolve())
    assert.equal(document.activeElement, otherRow ? previous : find('input[type="search"]'))
    assert.equal(ui.downloadReads, 0)
    assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/' + operation])
  })
}

test('Restore returns focus to search after the Download control was remounted during the read', async t => {
  const record = { ...server, status: 'revoked', archived_at: '2025-03-01T00:00:00Z', has_retained_certificate: true }
  const ui = setup(t, [record])
  await ui.render('/archive')
  const rowAction = label => [...document.querySelectorAll('tbody button')].find(button => button.textContent.startsWith(label))
  const previous = rowAction('Download certificate')
  const delay = Promise.withResolvers()
  ui.archiveDelay = delay.promise
  ui.approve = true
  const restore = rowAction('Restore ')
  restore.focus()
  await act(async () => restore.click())
  assert.equal(ui.archiveReads, 2)
  await enterText('input[type="search"]', 'no matching certificate')
  assert.equal(rowAction('Download certificate'), undefined)
  await enterText('input[type="search"]', record.cn)
  const remounted = rowAction('Download certificate')
  assert.notEqual(remounted, previous)
  remounted.focus()
  assert.equal(document.activeElement, remounted)

  ui.certificates = []
  await act(async () => delay.resolve())
  assert.equal(document.activeElement, find('input[type="search"]'))
  assert.equal(ui.downloadReads, 0)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/restore'])
})

for (const fails of [false, true]) {
  test(`Restore ignores a double activation and unlocks after ${fails ? 'a write error' : 'success'}`, async t => {
    t.mock.method(console, 'error', () => {})
    const record = { ...server, status: 'revoked', archived_at: '2025-03-01T00:00:00Z' }
    const other = { ...record, id: 'other', serial: '4321' }
    const ui = setup(t, [record, other])
    const confirmation = t.mock.method(globalThis, 'confirm')
    await ui.render('/archive')
    const write = Promise.withResolvers()
    ui.postDelay = write.promise
    ui.problem = fails ? { status: 409, data: { error: 'Could not restore the record.' } } : null
    ui.approve = true
    const [restore, otherRestore] = document.querySelectorAll('tbody button')
    restore.focus()
    await act(async () => {
      restore.click()
      restore.click()
      otherRestore.click()
    })
    assert.equal(confirmation.mock.callCount(), 1)
    assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/restore'])
    assert.equal(restore.getAttribute('aria-disabled'), 'true')

    ui.certificates = fails ? [record, other] : [other]
    await act(async () => write.resolve())
    if (fails) {
      assert.equal(document.activeElement, restore)
      assert.deepEqual(ui.errors, ['Could not restore the record.'])
    }
    assert.equal(find('tbody button').getAttribute('aria-disabled'), 'false')
    ui.problem = null
    ui.certificates = []
    await click('tbody button')
    assert.equal(confirmation.mock.callCount(), 2)
    assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/restore', `/api/certs/${fails ? 'source' : 'other'}/restore`])
    assert.match(document.body.textContent, /No archived certificates/)
  })
}

for (const [page, selector, operation] of [
  ['/inventory', revoke, 'revoke'],
  ['/inventory', archive, 'archive'],
  ['/archive', 'tbody button', 'restore'],
]) {
  const list = page.slice(1)
  const record = operation === 'revoke' ? failed : {
    ...server, status: 'expired', not_after: '2025-02-01T00:00:00Z', archived_at: '2025-03-01T00:00:00Z',
  }
  const success = {
    revoke: 'Certificate revoked.',
    archive: 'Certificate archived.',
    restore: 'Certificate restored to inventory.',
  }[operation]
  const path = '/api/certs/' + record.id + '/' + operation

  test(`${operation} keeps success visible after refresh failures and retries only the list`, async t => {
    t.mock.method(console, 'error', () => {})
    const ui = setup(t, [record])
    await ui.render(page)
    ui.approve = true
    ui.offline = true
    ui.certificates = operation === 'revoke' ? [{ ...record, status: 'revoked' }] : []
    const action = find(selector)
    action.focus()
    await click(selector)
    assert.equal(find(selector), null)
    const retry = find('.error-panel button')
    assert.equal(document.activeElement, retry)
    assert.equal(find('[role=alert]').textContent, `${success} Could not refresh the certificate ${list}. Try again reloads the list.`)
    assert.deepEqual(ui.posts.map(post => post.path), [path])
    assert.equal(ui[list + 'Reads'], 2)
    assert.deepEqual(ui.errors, [])
    assert.equal(ui.successes.length, 1)

    ui.successes.length = 0
    const delay = Promise.withResolvers()
    ui[list + 'Delay'] = delay.promise
    await click('.error-panel button')
    assert.equal(find('.error-panel [role=status]').textContent, `${success} Reloading the list…`)
    await act(async () => delay.resolve())
    assert.equal(find('[role=alert]').textContent, `${success} Could not refresh the certificate ${list}. Try again reloads the list.`)
    assert.equal(document.activeElement, retry)
    assert.equal(ui[list + 'Reads'], 3)

    ui.offline = false
    await click('.error-panel button')
    assert.equal(document.activeElement, find('input[type="search"]'))
    assert.equal(find('.error-panel'), null)
    assert.ok(!document.body.textContent.includes(success))
    assert.equal(ui[list + 'Reads'], 4)
    assert.deepEqual(ui.posts.map(post => post.path), [path])
  })

  test(`${operation} leaves focus outside the list alone if refresh fails`, async t => {
    t.mock.method(console, 'error', () => {})
    const ui = setup(t, [record])
    await ui.render(page)
    const action = find(selector)
    const heading = find('h1')
    heading.tabIndex = -1
    const delay = Promise.withResolvers()
    ui[list + 'Delay'] = delay.promise
    ui.approve = true
    ui.offline = true
    action.focus()
    await click(selector)
    assert.equal(ui[list + 'Reads'], 2)
    heading.focus()
    await act(async () => delay.resolve())
    assert.ok(find('.error-panel button'))
    assert.equal(document.activeElement, heading)
    assert.deepEqual(ui.posts.map(post => post.path), [path])
  })

  test(`${operation} preserves focus if the user moves it while the request is pending`, async t => {
    const ui = setup(t, [record])
    await ui.render(page)
    const action = find(selector)
    const elsewhere = find('h1')
    elsewhere.tabIndex = -1
    const delay = Promise.withResolvers()
    // Cover a move during the inventory refresh and during the POST.
    if (operation === 'revoke') ui.inventoryDelay = delay.promise
    else ui.postDelay = delay.promise
    ui.approve = true
    ui.certificates = operation === 'revoke' ? [{ ...record, status: 'revoked' }] : []
    action.focus()
    await click(selector)
    assert.equal(document.activeElement, action)
    if (operation === 'revoke') assert.equal(ui.inventoryReads, 2)
    elsewhere.focus()
    await act(async () => delay.resolve())
    assert.equal(find(selector), null)
    assert.equal(document.activeElement, elsewhere)
    assert.deepEqual(ui.posts.map(post => post.path), [path])
  })
}

test('viewers can see archived records but cannot restore them', async t => {
  const ui = setup(t, [{ ...server, status: 'revoked', archived_at: '2025-03-01T00:00:00Z' }], 'viewer')
  await ui.render('/archive')
  assert.ok(find('tbody').textContent.includes(server.serial))
  assert.equal(find('tbody button'), null)
  assert.deepEqual(ui.posts, [])
})
