import axios from 'axios'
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

function setup(t, certificates, role = 'admin', width = role === 'viewer' ? 390 : 1280, integrated = false) {
  const window = new Window({ width })
  // Happy DOM omits the default size that react-hook-form uses to detect edited selects.
  if (!('size' in window.HTMLSelectElement.prototype)) window.HTMLSelectElement.prototype.size = 0
  const ui = { admin: { id: 11, role, operation_scope: 'scope', operation_session: 'session' }, certificates, inventoryReads: 0, archiveReads: 0, downloadReads: 0, posts: [], errors: [], successes: [], approve: false }
  Object.defineProperty(window.navigator, 'clipboard', {
    value: { writeText: async value => { ui.copied = value; await ui.copyDelay } },
  })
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
    async get(path, { params = {}, headers } = {}) {
      if (path === '/api/operations') return { data: ui.journal }
      if (path === '/api/operations/status') {
        ui.statusHeaders = headers
        ui.statusReads = (ui.statusReads ?? 0) + 1
        if (ui.statusError) throw ui.statusError
        return { data: { operation: await ui.operation } }
      }
      if (path === '/api/settings/ca') {
        await ui.settingsDelay
        return { data: ui.settings ?? {} }
      }
      if (path.endsWith('/download')) ui.downloadReads++
      if (path === '/api/certs' || path === '/api/certs/archived') {
        if (path === '/api/certs') {
          ui.inventoryReads++
          if (ui.get) return ui.get(path, params)
          await ui.inventoryDelay
          if (!ui.offline) return pageOf(ui.certificates.filter(c =>
            (!params.status || params.status === c.status) &&
            (!params.q || c.cn.includes(params.q) || c.serial?.includes(params.q) || c.sans?.some(s => s.includes(params.q)))))
        } else {
          ui.archiveReads++
          await ui.archiveDelay
        }
        if (ui.offline) throw new Error('Offline')
        return { data: { certificates: ui.certificates } }
      }
      if (ui.detail) return ui.detail(path)
      await ui.sourceDelay
      if (ui.sourceError) throw ui.sourceError
      return { data: { certificate: certificates.find(c => path === '/api/certs/' + c.id) } }
    },
    async put(path, body) { return ui.put(path, body) },
    async post(path, body, config) {
      ui.lastHeaders = config?.headers
      ui.posts.push({ path, body })
      await ui.postDelay
      if (ui.networkFailure) throw new Error('Network request failed')
      if (ui.problem) throw { isAxiosError: true, response: {
        headers: [400, 422].includes(ui.problem.status) ? { 'x-step-operation': 'rejected' } : {},
        ...ui.problem,
      } }
      return { data: ui.result }
    },
  }
  const watchSigning = () => () => {}
  const verifySigning = async () => {
    if (ui.session) ui.refreshRequested = true
    return !ui.session
  }
  const mocks = {
    '@/lib/api': load('lib/api.ts', { axios: { default: { create: () => http } } }),
    '@/contexts/AuthContext': { useAuth: () => ({ admin: ui.admin, verifySigning, watchSigning }) },
    '@/app/navigation': { PageTitle: ({ children }) => createElement('div', { className: 'title-row' },
      createElement('button', { type: 'button', 'aria-label': 'Open navigation' }), createElement('h1', null, children)) },
    '@/lib/navigation-guard': { useRegisterNavigationGuard() {} },
    '@/lib/utils': load('lib/utils.ts'),
    '@/lib/inventory-account': load('lib/inventory-account.ts'),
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
    'react-hot-toast': { toast: { success: text => ui.successes.push(text), remove: id => ui.successes.splice(id - 1, 1), error: text => ui.errors.push(text) } },
  }
  mocks['@/lib/auth'] = { authApi: { me: async () => ({ ...ui.admin, admin: ui.admin, ...ui.session }) } }
  let wrap = child => child
  if (integrated) {
    // Use the real auth client and Axios response chain, replacing only transport.
    const client = axios.create({ adapter: async config => {
      assert.equal(config.url, '/api/auth/me')
      try {
        const data = ui.me ? await ui.me() : { authenticated: true, ...ui.admin, admin: ui.admin }
        return { config, data, status: 200, headers: {} }
      } catch (error) {
        throw new axios.AxiosError('synthetic session failure', undefined, config, undefined,
          { config, headers: {}, ...error.response })
      }
    } })
    const api = { default: client }
    const context = load('contexts/AuthContext.tsx', { ...mocks, '@/lib/api': api,
      '@/lib/auth': load('lib/auth.ts', { './api': api }) })
    mocks['@/contexts/AuthContext'] = context
    const { AuthGate, CertificateAccess } = load('components/auth/AuthGate.tsx', {
      ...mocks, '@/components/ThemeToggle': {}, './LoginScreen': { LoginScreen: () => 'Sign in' },
      '@/lib/page-access': load('lib/page-access.ts'), 'next/navigation': { usePathname: () => '/issue' },
    })
    wrap = child => createElement(context.AuthProvider, null, createElement(AuthGate, null, createElement(CertificateAccess, null, child)))
  }
  mocks['@/lib/operation'] = load('lib/operation.ts')
  mocks['@/components/SigningOperation'] = load('components/SigningOperation.tsx', mocks)
  mocks['@/components/IssuanceDefaults'] = load('components/IssuanceDefaults.tsx', mocks)
  const pages = new Map()
  ui.render = async (href, { reusePage = false } = {}) => {
    const [page, search] = href.split('?')
    ui.search = search
    if (!reusePage || !pages.has(page)) pages.set(page, load('app' + page + '/page.tsx', mocks).default)
    await act(async () => root.render(wrap(createElement(pages.get(page)))))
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
    assert.equal(opener.getAttribute('aria-label'), `Details for ${worker.cn}, serial ${worker.serial}, ID ${worker.id}`)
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

test('Details restores focus to sorting if the opener is gone', async t => {
  const ui = setup(t, [server], 'viewer')
  await ui.render('/inventory')
  await click(details)
  await enterText('#search', 'no matching row')
  assert.equal(find(details), null)
  await click('[aria-label="Close dialog"]')
  assert.equal(document.activeElement, find('thead button'))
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
  const navigation = document.createElement('dialog')
  document.body.prepend(navigation)
  // Select Details before the dialog has mounted, then start the write in the same commit.
  await act(async () => {
    find(details).focus()
    find(details).click()
    find(revoke).click()
  })
  assert.ok(find('dialog[open]'))
  assert.equal(find('dialog'), navigation)
  find('[aria-label="Close dialog"]').focus()
  await act(async () => refresh.resolve())
  navigation.remove()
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
    assert.equal(row.querySelector(details).getAttribute('aria-label'), `Details for ${cert.cn}, serial ${cert.serial}, ID ${cert.id}`)
    assert.equal(row.querySelector(revoke).getAttribute('aria-label'), `Revoke certificate for ${cert.cn}, serial ${cert.serial}, ID ${cert.id}`)
    const action = cert.key_delivery === 'failed' ? recovery : reissue
    assert.equal(row.querySelector('a').textContent, `${action} for ${cert.cn}, serial ${cert.serial}, ID ${cert.id}`)
    assert.equal(row.querySelector('a').getAttribute('href'), '/issue?renew=' + cert.id)
    const expires = row.querySelector('time')
    assert.equal(expires.dateTime, cert.not_after)
    assert.match(expires.lastElementChild.textContent, /\d{2}:\d{2} [AP]M/)
  }
  assert.equal(expired.querySelector(archive).getAttribute('aria-label'), `Archive certificate for ${server.cn}, serial 123, ID expired`)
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
      if (recorded) assert.match(replacement.parentElement.textContent, /Revoke this serial in Inventory before retrying/)
      else {
        assert.match(replacement.parentElement.textContent, /Check Operations.*Do not retry.*Only if the key is lost/)
        assert.doesNotMatch(replacement.parentElement.textContent, /before retrying/)
      }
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
          ? recorded ? 'Revoke this serial in Inventory before retrying.' : 'Check Operations and verify the result with the CA. Do not retry. Only if the key is lost, revoke the verified new serial.'
          : recorded
            ? 'Confirm the new serial in Inventory before revoking it there. If you cannot confirm it there, ask a CA administrator'
            : 'Ask a CA administrator to identify the replacement'
        assert.ok(result.lastElementChild.textContent.startsWith(expected))
        assert.equal(result.textContent.split(expected).length, 2)
        assert.equal(result.textContent.includes(instruction), false)
        assert.equal(result.textContent.match(/Revoke this serial/g)?.length ?? 0, serial && recorded ? 1 : 0)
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
  assert.match(text, /Verify the issuer and public key before taking action/)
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
        if (data.code === 'delivery_failed') assert.match(alert.textContent, /Revoke this serial in Inventory before retrying/)
        else assert.match(alert.textContent, /Check Operations.*Do not retry.*Only if the key is lost/)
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

test('a delivery failure requires a deliberate new request before another attempt', async t => {
  const ui = setup(t, [server])
  ui.problem = problems[0]
  await ui.render('/issue?renew=source')
  await click('button[type=submit]')
  assert.match(find('[role=alert]').textContent, /Key bundle unavailable/)
  assert.equal(find('button[type=submit]').disabled, false)
  ui.operation = { key: ui.lastHeaders['Idempotency-Key'], state: 'delivery_failed', serial: failed.serial, certificate_id: failed.id }
  await act(async () => find('form').requestSubmit())
  assert.equal(ui.posts.length, 1)
  await act(async () => [...document.querySelectorAll('button')].find(button => button.textContent === 'Start a new request').click())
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
  ui.approve = true
  const filter = find('#status')
  const delay = Promise.withResolvers()
  await act(async () => {
    filter.value = 'active'
    filter.dispatchEvent(new window.Event('change', { bubbles: true }))
  })
  ui.inventoryDelay = delay.promise
  find(revoke).focus()
  await click(revoke)
  assert.equal(ui.inventoryReads, 3)
  const previous = find(details)
  previous.focus()
  assert.equal(document.activeElement, previous)
  ui.certificates = [{ ...failed, status: 'revoked' }]
  await act(async () => delay.resolve())
  assert.equal(find('tbody a'), null)
  assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/replacement/revoke'])
  assert.match(ui.successes[0], /Certificate revoked.*Issue Certificate/)
  assert.equal(find(details), null)
  assert.equal(document.activeElement, filter)
})

test('a superseded revoke refresh cannot move focus from remounted Details', async t => {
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
  ui.approve = true
  ui.inventoryDelay = delay.promise
  find(revoke).focus()
  await click(revoke)
  assert.equal(ui.inventoryReads, 3)

  ui.inventoryDelay = null
  await selectStatus('revoked')
  assert.equal(find(details), null)
  await selectStatus('active')
  const remounted = find(details)
  assert.notEqual(remounted, previous)
  remounted.focus()
  assert.equal(document.activeElement, remounted)

  await act(async () => delay.resolve())
  assert.equal(find(details), remounted)
  assert.equal(document.activeElement, remounted)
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
      assert.ok(ui.prompt.includes(`\nSerial number\n${serial || 'Unavailable'}\n`))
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

const pageOf = (certificates, total = certificates.length, has_more = false) => ({ data: { certificates, total, has_more } })
const submitDetails = 'dialog button[type=submit]'
const record = { ...server, owner: 'operator', inventory_owner: 'Ada', service: 'Web', version: 1, source: 'step_ui', last_observed_at: server.created_at }

test('a late first page cannot replace a filtered result, even if cancellation is ignored', async t => {
  const ui = setup(t, [], 'viewer')
  let resolve
  ui.get = (_, params) => {
    assert.equal(params.limit, 50)
    assert.equal(params.offset, 0)
    return params.status ? pageOf([{ ...record, status: 'expired' }]) : new Promise(done => { resolve = done })
  }
  await ui.render('/inventory')
  await act(async () => {
    find('#status').value = 'expired'
    find('#status').dispatchEvent(new window.Event('change', { bubbles: true }))
  })
  await act(async () => resolve(pageOf([csr])))
  assert.match(find('tbody').textContent, /service.example.test.*Step UI/)
  await click(details)
  assert.match(find('dialog').textContent, /Recorded byoperator.*Last observed.*Owner · Ada.*Service · Web/)
  assert.equal(find(submitDetails), null)
})

test('conflict replaces stale details and a successful retry survives a failed refresh', async t => {
  const ui = setup(t, [record])
  let attempts = 0
  ui.put = (path, body) => {
    assert.equal(path, '/api/certs/source/metadata')
    assert.equal(body.version, ++attempts)
    if (attempts === 1) {
      ui.certificates = [{ ...record, version: 2, inventory_owner: 'Lin' }]
      throw { response: { status: 409, data: { certificate: ui.certificates[0] } } }
    }
    ui.offline = true
    ui.certificates = [{ ...record, version: 3, service: 'Mail', inventory_owner: 'Lin' }]
    return { data: { certificate: ui.certificates[0] } }
  }
  await ui.render('/inventory')
  await click(details)
  await click(submitDetails)
  assert.match(find('dialog').textContent, /not saved/)
  assert.equal(find('[name=inventory_owner]').value, 'Lin')
  assert.equal(attempts, 1)
  find('[name=service]').value = 'Mail'
  await click(submitDetails)
  assert.equal(find('[name=service]').value, 'Mail')
  assert.match(find('dialog').textContent, /details saved/)
  await click('button[aria-label="Close dialog"]')
  assert.match(find('[role=alert]').textContent, /Could not refresh.*Try again/)
  assert.equal(find('tbody'), null)
  ui.offline = false
  await click('.error-panel button')
  assert.equal(attempts, 2)
  assert.ok(find('tbody'))
})

test('editing the last matching record returns to the last page and keeps filters', async t => {
  const ui = setup(t, [])
  const requests = []
  let saved = false
  ui.get = (_, params) => {
    requests.push(params)
    return pageOf(saved ? (params.offset ? [] : [csr]) : [record], saved ? 50 : 51, !saved && !params.offset)
  }
  ui.put = () => {
    saved = true
    ui.detail = () => ({ data: { certificate: { ...record, version: 2, service: '' } } })
    return ui.detail()
  }
  await ui.render('/inventory')
  await act(async () => {
    const input = find('details input')
    Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(input, 'Web')
    input.dispatchEvent(new window.Event('input', { bubbles: true }))
  })
  await click('nav button:last-child')
  await click(details)
  find('[name=service]').value = ''
  await click(submitDetails)
  assert.deepEqual(requests.slice(-3).map(p => [p.offset, p.service]), [[50, 'Web'], [50, 'Web'], [0, 'Web']])
  assert.match(find('dialog').textContent, /no longer matches/)
  await click('button[aria-label="Close dialog"]')
  assert.ok(find('nav button:last-child').disabled)
  await click('.inventory-filters .clear-filters')
  assert.equal(requests.at(-1).service, '')
})

for (const [format, expected] of [['hex', '0x101'], ['decimal', '101'], [undefined, '101']]) {
  test('details display and copy the searchable serial for ' + (format || 'unknown format'), async t => {
    const ui = setup(t, [{ ...record, key_delivery: 'failed', serial: '101', serial_format: format }], 'viewer')
    await ui.render('/inventory')
    assert.equal(find('tbody code').textContent, expected)
    await click(details)
    assert.equal(find('dialog code').textContent, expected)
    await click('dialog code + button')
    assert.equal(ui.copied, expected)
    assert.equal(find('dialog [aria-live]').textContent, 'Serial copied.')
    assert.deepEqual(ui.successes, [])
  })
}

test('sorting preserves the header and paging focuses the first header without stealing focus on arrival', async t => {
  const ui = setup(t, [])
  ui.get = () => pageOf([record], 51, true)
  await ui.render('/inventory')
  const first = find('thead button')
  const status = find('thead th:nth-child(2) button')
  let resolve
  ui.get = () => new Promise(done => { resolve = done })
  status.focus()
  await act(async () => status.click())
  assert.equal(document.activeElement, status)
  await act(async () => resolve(pageOf([record], 51, true)))
  assert.equal(document.activeElement, status)
  assert.equal(status.parentElement.getAttribute('aria-sort'), 'ascending')
  find('nav button:last-child').focus()
  await click('nav button:last-child')
  assert.equal(document.activeElement, first)
  await act(async () => resolve(pageOf([csr], 51)))
  assert.equal(document.activeElement, first)
  await click('nav button:first-child')
  find('#search').focus()
  await act(async () => resolve(pageOf([record], 51, true)))
  assert.equal(document.activeElement, find('#search'))
})

async function filterBy(selector, value) {
  await act(async () => {
    const field = find(selector)
    if (field.tagName === 'INPUT') {
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(field, value)
      field.dispatchEvent(new window.Event('input', { bubbles: true }))
    } else {
      field.value = value
      field.dispatchEvent(new window.Event('change', { bubbles: true }))
    }
  })
}

for (const [status, conflict] of [['expired', false], ['revoked', true]]) {
  test('explain ' + status + ' after the active search refreshes successfully', async t => {
    const ui = setup(t, [record])
    let finish
    ui.put = () => {
      ui.get = () => new Promise(resolve => { finish = resolve })
      const data = { certificate: { ...record, version: 2, status } }
      ui.detail = () => ({ data })
      if (conflict) throw { response: { status: 409, data } }
      return { data }
    }
    await ui.render('/inventory')
    await filterBy('#status', 'active')
    await filterBy('#search', record.cn)
    await click(details)
    await click(submitDetails)
    const notice = () => find('dialog [aria-atomic=true][tabindex]').textContent
    assert.match(notice(), conflict ? /not saved/ : /details saved/)
    assert.doesNotMatch(notice(), /no longer/)
    await act(async () => finish(Promise.reject(new Error('offline'))))
    assert.doesNotMatch(notice(), /no longer/)
    ui.get = () => pageOf([])
    await click('dialog [role=alert] button')
    assert.match(notice(), new RegExp(status + '.*no longer matches.*active status filter.*Clear filters'))
    await click('button[aria-label="Close dialog"]')
    assert.equal(find('#search').value, record.cn)
    assert.match(document.body.textContent, /no longer matches/)
  })
}

for (const scenario of ['expiry window', 'Archive', 'Unicode', 'another page']) {
  test('edit result handles ' + scenario, async t => {
    const original = { ...record, inventory_owner: 'ΟΣ' }
    const ui = setup(t, [original])
    const current = { ...original, version: 2 }
    ui.put = () => {
      if (scenario === 'expiry window') current.status = 'expired'
      if (scenario === 'Archive') current.archived_at = record.created_at
      ui.detail = () => ({ data: { certificate: current } })
      ui.get = () => scenario === 'Unicode' ? pageOf([current])
        : scenario === 'another page' ? pageOf([csr], 51, true) : pageOf([])
      if (current.archived_at) throw { response: { status: 409, data: { certificate: current } } }
      return { data: { certificate: current } }
    }
    await ui.render('/inventory')
    if (scenario === 'expiry window') await filterBy('details label:last-child select', '7')
    else await filterBy('details label:nth-child(2) input', 'οσ')
    await click(details)
    await click(submitDetails)
    const notice = find('dialog [role=status]').textContent
    if (scenario === 'Archive') {
      assert.match(notice, /not saved because this certificate was archived/)
      assert.doesNotMatch(notice, /Another administrator/)
      assert.equal(find(submitDetails), null)
    }
    if (scenario === 'Unicode') assert.match(notice, /Inventory details saved.*ID source/)
    else assert.ok(notice.includes(scenario), notice)
    assert.doesNotMatch(notice, /no longer matches/)
  })
}

test('canceling revocation shows the confirmed hex serial and sends no write', async t => {
  const ui = setup(t, [{ ...record, serial: '101', serial_format: 'hex' }])
  ui.approve = false
  await ui.render('/inventory')
  await click(revoke)
  assert.ok(ui.prompt.includes(`Revoke ${record.cn} in Step CA?\nSerial number\n0x101\nRecord ID: source`))
  assert.deepEqual(ui.posts, [])
  assert.deepEqual(ui.successes, [])
  assert.ok(find(revoke))
})

async function escapeDetails() {
  await act(async () => find('dialog').dispatchEvent(new window.Event('cancel', { cancelable: true })))
  assert.equal(find('dialog'), null)
}

for (const field of ['service', 'owner']) {
  test('multi-page ' + field + ' exclusion after ' + (field === 'service' ? 'save' : 'conflict'), async t => {
    const ui = setup(t, [])
    const later = field === 'owner'
    const original = { ...record, service: 'Batch', inventory_owner: 'ΟΣ' }
    const rows = Array.from({ length: 52 }, (_, i) => ({ ...original, id: 'item' + i }))
    const id = later ? 'item50' : 'item0'
    const calls = []
    ui.get = (_, params) => {
      calls.push(params.offset)
      return pageOf(rows.slice(params.offset, params.offset + 50), rows.length, params.offset + 50 < rows.length)
    }
    let payload
    ui.put = (_, body) => {
      payload = body
      const [old] = rows.splice(later ? 50 : 0, 1)
      const data = { certificate: { ...old, version: 2, inventory_owner: later ? 'Ada' : 'ΟΣ',
        service: later ? 'Batch' : 'Mail', unmatched_filters: [field] } }
      ui.detail = () => ({ data })
      if (later) throw { response: { status: 409, data } }
      return { data }
    }
    await ui.render('/inventory')
    await filterBy('details input', 'Batch')
    await filterBy('details label:nth-child(2) input', 'οσ')
    if (later) await click('nav button:last-child')
    const button = find('#inventory-details-' + id)
    button.focus()
    await act(async () => button.click())
    find('[name=service]').value = 'Mail'
    const before = calls.length
    await click(submitDetails)
    assert.equal(payload.filter_owner, 'οσ')
    assert.equal(payload.filter_service, 'Batch')
    assert.deepEqual(calls.slice(before), [later ? 50 : 0])
    const notice = find('dialog [role=status]').textContent
    assert.match(notice, later ? /not saved.*no longer matches the Owner filter/ : /saved.*no longer matches the Service filter/)
    assert.doesNotMatch(notice, /another page/)
    await escapeDetails()
    assert.equal(document.activeElement, find('thead button'))
  })
}

for (const timing of ['after refresh', 'during refresh', 'while typing']) {
  test('Escape restores the correct details button ' + timing, async t => {
    const ui = setup(t, [csr, record])
    let finish
    ui.put = () => {
      const certificate = { ...record, version: 2 }
      ui.get = () => new Promise(resolve => { finish = () => resolve(pageOf([certificate, csr])) })
      return { data: { certificate } }
    }
    await ui.render('/inventory')
    const selector = '#inventory-details-source'
    find(selector).focus()
    await click(selector)
    await click(submitDetails)
    if (timing === 'after refresh') await act(async () => finish())
    await escapeDetails()
    if (timing !== 'after refresh') {
      assert.equal(document.activeElement, find('thead button'))
      if (timing === 'while typing') find('#search').focus()
      await act(async () => finish())
    }
    assert.equal(document.activeElement, find(timing === 'while typing' ? '#search' : selector))
  })
}

for (const outcome of ['save', 'conflict', 'denied']) {
  test('a late ' + outcome + ' cannot replace another record with the same name and serial', async t => {
    const other = { ...record, id: 'other', inventory_owner: 'Other team' }
    const ui = setup(t, [record, other])
    const pending = Promise.withResolvers()
    const writes = []
    ui.put = (path, body) => {
      writes.push({ path, body })
      return pending.promise
    }
    await ui.render('/inventory')
    await click('#inventory-details-source')
    await act(async () => {
      find(submitDetails).click()
      find(submitDetails).click()
    })
    await escapeDetails()
    await click('#inventory-details-other')
    const field = find('[name=inventory_owner]')
    field.focus()
    field.value = 'Draft'
    const data = { certificate: { ...record, version: 2, inventory_owner: 'Changed' } }
    await act(async () => {
      if (outcome === 'save') pending.resolve({ data })
      else pending.reject({ response: { status: outcome === 'denied' ? 403 : 409, data } })
    })
    assert.deepEqual(writes.map(write => write.path), ['/api/certs/source/metadata'])
    assert.equal(document.activeElement, field)
    assert.equal(field.value, 'Draft')
    assert.match(find('dialog').textContent, /Record ID: other/)
    assert.doesNotMatch(find('dialog').textContent, /details saved|not saved|confirm the save|ID source/)
    await escapeDetails()
    assert.equal(document.activeElement, find('#inventory-details-other'))
    assert.match(document.body.textContent, outcome === 'denied' ? /ID: source.*confirm the save/ : /ID source/)
  })
}

test('collapsed filters identify all restrictions and clearing resets the server query', async t => {
  const ui = setup(t, [])
  let query
  ui.get = (_, params) => { query = params; return pageOf([]) }
  await ui.render('/inventory')
  await filterBy('details input', 'Mail')
  await filterBy('details label:nth-child(2) input', 'Łódź')
  await filterBy('details select', 'unknown')
  await filterBy('details label:last-child select', '30')
  assert.match(find('summary').textContent, /Service: Mail.*Owner: Łódź.*Source: unknown.*30 days/)
  assert.equal(query.source, 'unknown')
  assert.equal(query.expires_in, 30)
  await click('.inventory-filters .clear-filters')
  assert.equal(find('summary').textContent, 'Filters')
  assert.deepEqual([query.owner, query.service, query.source, query.expires_in, query.offset], ['', '', '', 0, 0])
})

test('cancel discards edits and saving empty fields uses the selected version', async t => {
  const ui = setup(t, [record])
  const writes = []
  ui.put = (_, body) => {
    writes.push(body)
    ui.certificates = [{ ...record, ...body, version: 2 }]
    return { data: { certificate: ui.certificates[0] } }
  }
  await ui.render('/inventory')
  await click(details)
  find('[name=inventory_owner]').value = 'Draft'
  await escapeDetails()
  assert.equal(writes.length, 0)
  await click(details)
  assert.equal(find('[name=inventory_owner]').value, 'Ada')
  find('[name=inventory_owner]').value = ''
  find('[name=service]').value = ''
  await click(submitDetails)
  assert.deepEqual(writes.map(w => [w.inventory_owner, w.service, w.version]), [['', '', 1]])
  assert.equal(document.activeElement, find('dialog [role=status]'))
})

test('changing search during a revoke never brings back rows for the previous filter', async t => {
  const ui = setup(t, [server])
  await ui.render('/inventory')
  const write = Promise.withResolvers()
  ui.approve = true
  ui.postDelay = write.promise
  await click(revoke)
  const reads = []
  ui.get = (_, params) => {
    const read = Promise.withResolvers()
    reads.push({ ...read, params })
    return read.promise
  }
  find('#search').focus()
  await enterText('#search', 'device')
  assert.equal(find('tbody'), null)
  await act(async () => write.resolve())
  assert.equal(find('tbody'), null)
  assert.deepEqual(reads.map(r => r.params.q), ['device', 'device'])
  await act(async () => reads[1].resolve(pageOf([csr])))
  await act(async () => reads[0].resolve(pageOf([server])))
  assert.equal(find('tbody code').textContent, csr.serial)
  assert.equal(document.activeElement, find('#search'))
  assert.match(ui.successes[0], /Record ID: source/)
  assert.equal(ui.posts.length, 1)
})

for (const conflict of [false, true]) {
  test('a failed refresh stays with the focused ' + (conflict ? 'conflict' : 'save') + ' and retry only reads', async t => {
    const original = { ...record, cn: 'long.'.repeat(39) + 'dev' }
    const ui = setup(t, [original], 'admin', 320)
    const refresh = Promise.withResolvers()
    let writes = 0
    ui.put = () => {
      writes++
      ui.inventoryDelay = refresh.promise
      ui.offline = true
      const data = { certificate: { ...original, version: 2, inventory_owner: 'Updated' } }
      ui.certificates = [data.certificate]
      if (conflict) throw { response: { status: 409, data } }
      return { data }
    }
    await ui.render('/inventory')
    await click(details)
    await click(submitDetails)
    const result = find('dialog [role=status]')
    assert.equal(document.activeElement, result)
    const reveal = t.mock.method(result, 'scrollIntoView', () => {})
    await act(async () => refresh.resolve())
    assert.equal(find('dialog [role=alert]'), result)
    assert.equal(result.getAttribute('aria-atomic'), 'true')
    assert.match(result.textContent, conflict ? /not saved.*ID source.*Could not refresh/ : /details saved.*ID source.*Could not refresh/)
    assert.equal(result.textContent.includes(original.cn), false)
    assert.ok(find('dialog').textContent.includes(original.cn))
    assert.match(result.textContent, /Try again refreshes Inventory without saving again\./)
    assert.equal(result.querySelector('button').textContent, 'Try again')
    assert.deepEqual(reveal.mock.calls.at(-1).arguments, [{ block: 'center' }])
    assert.equal(find('#save-check').textContent, 'Refresh before saving further changes.')
    assert.doesNotMatch(find('dialog').textContent, /Your draft is still here/i)
    assert.equal(find(submitDetails).getAttribute('aria-describedby'), 'save-check')
    await enterText('[name=service]', 'Later edit')
    ui.offline = false
    await click('dialog [role=alert] button')
    assert.equal(find('#save-check'), null)
    assert.equal(find('[name=service]').value, 'Later edit')
    assert.equal(ui.inventoryReads, 3)
    assert.equal(writes, 1)
    assert.equal(document.activeElement, result)
    assert.equal(find('dialog [role=alert]'), null)
    assert.equal(find('[name=inventory_owner]').value, 'Updated')
  })
}

test('copy errors stay in Details and a late copy cannot report success on a different record', async t => {
  const ui = setup(t, [record, csr], 'viewer')
  await ui.render('/inventory')
  await click(details)
  const pending = Promise.withResolvers()
  ui.copyDelay = pending.promise
  await click('dialog code + button')
  await escapeDetails()
  await click('#inventory-details-device')
  await act(async () => pending.resolve())
  assert.equal(find('dialog [aria-live]').textContent, '')
  const denied = Promise.withResolvers()
  ui.copyDelay = denied.promise
  await click('dialog code + button')
  await act(async () => denied.reject(new Error('Denied')))
  assert.match(find('dialog [aria-live]').textContent, /Copy failed.*manually/)
  assert.equal(find('dialog code').textContent, csr.serial)
  assert.deepEqual(ui.errors, [])
  assert.doesNotMatch(find('dialog').textContent, /Owner · Owner|Source · Source/)
})

test('loading and retry stay below the same sort controls through failure and empty results', async t => {
  const ui = setup(t, [])
  const read = Promise.withResolvers()
  ui.inventoryDelay = read.promise
  ui.offline = true
  await ui.render('/inventory')
  const header = find('thead button')
  const below = selector => assert.ok(header.compareDocumentPosition(find(selector)) & window.Node.DOCUMENT_POSITION_FOLLOWING)
  below('.loading-area')
  await act(async () => read.resolve())
  below('.error-panel')
  ui.offline = false
  await click('.error-panel button')
  below('.empty-state')
  assert.equal(find('thead button'), header)
  const sort = Promise.withResolvers()
  ui.inventoryDelay = sort.promise
  header.focus()
  await act(async () => header.click())
  below('.loading-area')
  await act(async () => sort.resolve())
  assert.equal(document.activeElement, header)
  below('.empty-state')
})

test('a late list failure after saving does not interrupt a draft in a different dialog', async t => {
  const other = { ...record, id: 'other' }
  const ui = setup(t, [record, other], 'admin', 320)
  const write = Promise.withResolvers()
  const read = Promise.withResolvers()
  ui.put = () => write.promise
  await ui.render('/inventory')
  await click(details)
  await click(submitDetails)
  await escapeDetails()
  await click('#inventory-details-other')
  const field = find('[name=service]')
  field.focus()
  field.value = 'Draft'
  ui.get = () => read.promise
  await act(async () => write.resolve({ data: { certificate: { ...record, version: 2 } } }))
  await act(async () => read.reject(new Error('Offline')))
  assert.equal(document.activeElement, field)
  assert.equal(field.value, 'Draft')
  assert.equal(find('dialog [role=alert]'), null)
  assert.doesNotMatch(find('dialog').textContent, /details saved|ID source|Try again/)
  await escapeDetails()
  assert.equal(document.activeElement, find('.error-panel button'))
  assert.match(document.body.textContent, /details saved.*ID source.*Could not refresh/)
})

for (const [format, expected, recovery, problem] of [
  ['hex', '0x101', true, null],
  ['hex', '0x101', false, problems[0]],
  ['hex', '0x101', true, problems[2]],
  ['decimal', '101', false, null],
  [undefined, '101', true, problems[0]],
  [undefined, '00AB', false, null],
]) {
  test(`Inventory to Issue keeps ${expected} (${format ?? 'legacy'}, ${problem?.data.code ?? 'success'})`, async t => {
    const raw = expected === '00AB' ? expected : '101'
    const original = { ...server, serial: raw, serial_format: format, key_delivery: recovery ? 'failed' : undefined }
    const twin = { ...server, id: 'twin', serial: '101', serial_format: format === 'hex' ? 'decimal' : 'hex' }
    const ui = setup(t, [twin, original])
    await ui.render('/inventory')
    const row = find('#inventory-details-source').closest('tr')
    assert.equal(row.querySelector('code').textContent, expected)
    await ui.render(row.querySelector('a').getAttribute('href'))
    if (recovery) {
      assert.equal(find('section code').textContent, expected)
      await continueToReissue()
    }
    assert.equal(find('.panel code').textContent, expected)
    ui.problem = problem
    ui.result = { certificate: failed, download: { filename: 'example.zip' } }
    await click('button[type=submit]')
    assert.equal(find('.panel code').textContent, expected)
    if (problem) {
      const codes = [...find('[role=alert]').querySelectorAll('code')]
      assert.deepEqual(codes.map(code => code.textContent), [failed.serial, expected])
    } else assert.ok(find('#issued-certificate-title'))
    assert.equal(original.serial, raw)
    assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/renew'])
    assert.ok(!('serial' in ui.posts[0].body))
  })
}

for (const outcome of ['save', 'conflict']) {
  for (const [scenario, before, after] of [
    ['opener', details, '#inventory-details-source'],
    ['another row', '#inventory-details-device', '#inventory-details-device'],
    ['another action', '#inventory-revoke-device', '#inventory-revoke-device'],
    ['removed action', '#inventory-revoke-device', '#inventory-details-device'],
    ['removed row', details, 'thead button'],
    ['failed read', details, '.error-panel button'],
    ['search during PUT', '#search', '#search'],
    ['search during GET', details, '#search'],
    ['changed filter', details, '#search'],
    ['pagination', '#inventory-next', '#inventory-next'],
  ]) {
    test(`Escape before ${outcome} preserves focus for ${scenario}`, async t => {
      const ui = setup(t, [record, csr])
      const put = Promise.withResolvers()
      const get = Promise.withResolvers()
      const writes = []
      ui.put = path => { writes.push(path); return put.promise }
      ui.get = () => pageOf([record, csr], 51, true)
      await ui.render('/inventory')
      find(details).focus()
      await click(details)
      await click(submitDetails)
      await escapeDetails()
      assert.equal(document.activeElement, find(details))
      find(before).focus()
      ui.get = () => get.promise
      const current = { ...record, version: 2 }
      const data = { certificate: current }
      ui.detail = () => ({ data })
      await act(async () => {
        if (outcome === 'conflict') put.reject({ response: { status: 409, data } })
        else put.resolve({ data })
      })
      if (scenario === 'search during GET') find('#search').focus()
      if (scenario === 'changed filter') {
        ui.get = () => pageOf([csr])
        find('#search').focus()
        await enterText('#search', 'device')
      }
      const other = scenario === 'removed action' ? { ...csr, status: 'revoked' } : csr
      await act(async () => {
        if (scenario === 'failed read') get.reject(new Error('Offline'))
        else get.resolve(scenario === 'removed row' ? pageOf([other]) : pageOf([other, current], 51, true))
      })
      assert.ok(find(after))
      assert.equal(document.activeElement, find(after))
      if (scenario === 'removed row') assert.match(document.body.textContent, /Record ID source\. This record/)
      if (scenario === 'changed filter') assert.equal(find('#inventory-details-source'), null)
      if (scenario === 'failed read') {
        ui.get = () => pageOf([current])
        await click(after)
        assert.equal(document.activeElement, find('#search'))
      }
      assert.deepEqual(writes, ['/api/certs/source/metadata'])
    })
  }
}

for (const outcome of ['save', 'conflict', 'denied']) {
  for (const [label, selector] of [
    ['Close', 'dialog button[aria-label="Close dialog"]'],
    ['Copy', 'dialog code + button'],
    ['Download', 'dialog button.px-3'],
  ]) {
    test(`late ${outcome} leaves focus on ${label} through a failed refresh`, async t => {
      const original = { ...record, has_retained_certificate: true }
      const ui = setup(t, [original])
      const put = Promise.withResolvers()
      const read = Promise.withResolvers()
      ui.put = () => put.promise
      await ui.render('/inventory')
      await click(details)
      find(submitDetails).focus()
      await click(submitDetails)
      const target = find(selector)
      target.focus()
      ui.get = () => read.promise
      await act(async () => {
        const data = { certificate: { ...original, version: 2 } }
        if (outcome === 'save') put.resolve({ data })
        else put.reject({ response: { status: outcome === 'denied' ? 403 : 409, data } })
      })
      assert.equal(document.activeElement, target)
      if (outcome !== 'denied') {
        await act(async () => read.reject(new Error('Offline')))
        assert.ok(find('dialog [role=alert] button'))
        assert.equal(document.activeElement, target)
      } else assert.equal(ui.inventoryReads, 1)
    })
  }
}

for (const conflict of [false, true]) {
  for (const filtered of [false, true]) {
    test(`live status after ${conflict ? 'conflict' : 'save'} via ${filtered ? 'record' : 'page'} keeps the draft version`, async t => {
      const ui = setup(t, [record])
      const read = Promise.withResolvers()
      const versions = []
      const committed = { ...record, version: 2 }
      const latest = { ...record, status: conflict ? 'revoked' : 'expired', version: 3, service: 'New service', inventory_owner: 'New team' }
      const paths = []
      ui.detail = path => { paths.push(path); return { data: { certificate: latest } } }
      ui.put = (_, body) => {
        versions.push(body.version)
        ui.get = () => read.promise
        const data = { certificate: committed }
        if (conflict) throw { response: { status: 409, data } }
        return { data }
      }
      await ui.render('/inventory')
      if (filtered) await filterBy('#status', 'active')
      await click(details)
      await click(submitDetails)
      const field = find('[name=service]')
      field.focus()
      await enterText('[name=service]', 'Local draft')
      await act(async () => read.resolve(pageOf(filtered ? [] : [latest])))
      assert.deepEqual(paths, filtered ? ['/api/certs/source'] : [])
      assert.equal(document.activeElement, field)
      assert.equal(field.value, 'Local draft')
      assert.match(find('dialog').textContent, new RegExp('Status' + latest.status, 'i'))
      if (filtered) assert.match(find('dialog').textContent, /no longer matches the active status filter/)
      assert.match(find('dialog form [role=alert]').textContent, /previous version.*New team.*New service/)
      await click(submitDetails)
      assert.deepEqual(versions, [1])
      await click('dialog form button[type=button]')
      assert.equal(find('[name=service]').value, 'New service')
      assert.equal(find('[name=inventory_owner]').value, 'New team')
      assert.deepEqual(versions, [1])
    })
  }
}

test('a failed detail read retains the page, then retry detects archiving without another PUT', async t => {
  const ui = setup(t, [record])
  let writes = 0
  ui.put = () => {
    writes++
    ui.get = () => pageOf([csr])
    return { data: { certificate: { ...record, version: 2 } } }
  }
  ui.detail = async () => { throw new Error('Offline') }
  await ui.render('/inventory')
  await click(details)
  await click(submitDetails)
  assert.ok(find('#inventory-details-device'))
  assert.match(find('dialog [role=alert]').textContent, /details saved.*status may be out of date/)
  assert.match(find('#refresh-error').textContent, /Try again won’t repeat the save\./)
  await enterText('[name=service]', 'Keep this')
  ui.detail = () => ({ data: { certificate: { ...record, version: 2, archived_at: record.created_at } } })
  await click('dialog [role=alert] button')
  assert.match(find('dialog').textContent, /in Archive/)
  assert.equal(find('[name=service]').value, 'Keep this')
  assert.ok(find('[name=service]').readOnly)
  await click(submitDetails)
  assert.equal(writes, 1)
})

for (const operation of ['revoke', 'archive']) {
  for (const scenario of ['next', 'previous', 'disabled', 'offline', 'moved']) {
    test(`pagination focus during ${operation} POST and GET: ${scenario}`, async t => {
      const item = operation === 'archive' ? { ...record, status: 'revoked' } : record
      const ui = setup(t, [item])
      const post = Promise.withResolvers()
      const read = Promise.withResolvers()
      ui.approve = true
      ui.postDelay = post.promise
      ui.get = (_, params) => pageOf([item], 51, !params.offset)
      await ui.render('/inventory')
      if (scenario === 'previous') await click('#inventory-next')
      await click(operation === 'archive' ? archive : revoke)
      const target = find(scenario === 'previous' ? '#inventory-previous' : '#inventory-next')
      target.focus()
      ui.get = () => read.promise
      await act(async () => post.resolve())
      assert.equal(document.activeElement, target)
      if (scenario === 'moved') find('#search').focus()
      await act(async () => {
        if (scenario === 'offline') read.reject(new Error('Offline'))
        else read.resolve(scenario === 'disabled' ? pageOf([csr]) : pageOf([csr], 51, scenario !== 'previous'))
      })
      const expected = { disabled: 'thead button', offline: '.error-panel button', moved: '#search' }[scenario]
      assert.equal(document.activeElement, expected ? find(expected) : target)
      assert.equal(ui.posts.length, 1)
    })
  }
}

test('a late detail response cannot replace a changed filter or interrupt a new draft', async t => {
  const ui = setup(t, [record])
  const detail = Promise.withResolvers()
  const other = { ...record, id: 'other', cn: 'other.example.test' }
  let writes = 0
  ui.put = () => {
    writes++
    ui.get = () => pageOf([])
    return { data: { certificate: { ...record, version: 2 } } }
  }
  ui.detail = () => detail.promise
  await ui.render('/inventory')
  await click(details)
  await click(submitDetails)
  await escapeDetails()
  ui.get = () => pageOf([other])
  await enterText('#search', 'other')
  await click(details)
  const field = find('[name=service]')
  field.focus()
  await enterText('[name=service]', 'Other draft')
  await act(async () => detail.resolve({ data: { certificate: { ...record, version: 3, status: 'revoked' } } }))
  assert.equal(document.activeElement, field)
  assert.equal(field.value, 'Other draft')
  assert.match(find('dialog').textContent, /Record ID: other.*StatusActive/)
  assert.equal(find('#search').value, 'other')
  assert.equal(writes, 1)
})

test('when the focused download disappears on refresh, focus returns to the same record’s result', async t => {
  const original = { ...record, has_retained_certificate: true }
  const ui = setup(t, [original])
  const read = Promise.withResolvers()
  ui.put = () => {
    ui.get = () => read.promise
    return { data: { certificate: { ...original, version: 2 } } }
  }
  await ui.render('/inventory')
  await click(details)
  await click(submitDetails)
  find('dialog button.px-3').focus()
  await act(async () => read.resolve(pageOf([{ ...record, version: 2, status: 'expired' }])))
  assert.equal(find('dialog button.px-3'), null)
  assert.equal(document.activeElement, find('dialog [role=status]'))
  assert.match(find('dialog').textContent, /Statusexpired/)
})

for (const outcome of ['save', 'conflict', 'denied']) {
  for (const name of ['inventory_owner', 'service']) {
    test(`Shift+Tab to ${name} keeps the input and focus after ${outcome}`, async t => {
      const ui = setup(t, [record])
      const put = Promise.withResolvers()
      ui.put = () => put.promise
      await ui.render('/inventory')
      await click(details)
      const field = find('[name=' + name + ']')
      field.value = 'Draft'
      find(submitDetails).focus()
      await click(submitDetails)
      field.focus()
      assert.equal(field.readOnly, true)
      const certificate = { ...record, version: 2, [name]: 'Confirmed' }
      ui.certificates = [certificate]
      await act(async () => {
        if (outcome === 'save') put.resolve({ data: { certificate } })
        else put.reject({ response: { status: outcome === 'denied' ? 403 : 409, data: { certificate } } })
      })
      assert.ok(document.activeElement === field && field.isConnected)
      assert.equal(field.readOnly, false)
      assert.equal(field.value, outcome === 'denied' ? 'Draft' : 'Confirmed')
    })
  }
}

for (const [outcome, bottom] of [['save', 680], ['denied', 660], ['conflict', 720], ['rival', 855]]) {
  test(`dialog scrolls only far enough to reveal focused Close after ${outcome}`, async t => {
    const ui = setup(t, [record], 'admin', 320)
    const put = Promise.withResolvers()
    ui.put = () => put.promise
    await ui.render('/inventory')
    await click(details)
    find(submitDetails).focus()
    await click(submitDetails)
    const dialog = find('dialog')
    const close = [...dialog.querySelectorAll('button')].find(button => button.textContent === 'Close')
    close.focus()
    // Synthetic geometry from the 320 x 640 browser review. Happy DOM has no layout.
    dialog.scrollTop = 100
    t.mock.method(dialog, 'getBoundingClientRect', () => ({ top: 16, bottom: 624 }))
    t.mock.method(close, 'getBoundingClientRect', () => {
      const edge = (outcome === 'rival' && !find('dialog form [role=alert]') ? 680 : bottom) - (dialog.scrollTop - 100)
      return { top: edge - 44, bottom: edge }
    })
    const certificate = { ...record, version: 2 }
    ui.certificates = [{ ...certificate, version: outcome === 'rival' ? 3 : 2 }]
    await act(async () => {
      if (outcome === 'denied' || outcome === 'conflict') {
        put.reject({ response: { status: outcome === 'denied' ? 403 : 409, data: { certificate } } })
      } else put.resolve({ data: { certificate } })
    })
    assert.ok(document.activeElement === close)
    assert.equal(close.getBoundingClientRect().bottom, 616)
  })
}

for (const conflict of [false, true]) {
  test(`a draft stays editable while the read after ${conflict ? 'conflict' : 'save'} gates the next PUT`, async t => {
    const ui = setup(t, [record])
    const read = Promise.withResolvers()
    const writes = []
    const current = { ...record, version: 2 }
    ui.put = (_, body) => {
      writes.push(body)
      if (writes.length > 1) throw { response: { status: 500, data: { error: 'Save failed.' } } }
      ui.get = () => read.promise
      if (conflict) throw { response: { status: 409, data: { certificate: current } } }
      return { data: { certificate: current } }
    }
    await ui.render('/inventory')
    await click(details)
    await click(submitDetails)
    const field = find('[name=service]')
    field.focus()
    assert.equal(field.readOnly, false)
    await enterText('[name=service]', 'Later draft')
    assert.match(find('#save-check').textContent, /keep editing/)
    assert.match(find('dialog form').textContent, /Later edits are unsaved until you select Save details again\. Close discards edits\./)
    if (!conflict) assert.match(find('dialog [role=status]').textContent, /Inventory details saved\. Record ID source\./)
    await click(submitDetails)
    assert.equal(writes.length, 1)
    await act(async () => read.resolve(pageOf([{ ...current, status: 'expired' }])))
    assert.equal(field.value, 'Later draft')
    assert.match(find('dialog').textContent, /Statusexpired/)
    assert.equal(find(submitDetails).getAttribute('aria-disabled'), 'false')

    const verify = Promise.withResolvers()
    ui.get = () => verify.promise
    await click(submitDetails)
    assert.equal(writes[1].service, 'Later draft')
    assert.equal(writes[1].version, 2)
    assert.match(find('dialog').textContent, /Statusexpired.*Save failed/)
    await click(submitDetails)
    await act(async () => verify.reject(new Error('Offline')))
    assert.equal(find('#save-check').textContent, 'Refresh before saving further changes.')
    assert.match(find('dialog [role=alert]').textContent, /Save failed\. Record ID source\./)
    assert.doesNotMatch(find('dialog').textContent, /Your draft is still here/i)
    await click(submitDetails)
    assert.equal(writes.length, 2)
    ui.get = () => pageOf([{ ...current, status: 'revoked' }])
    await click('dialog [role=alert] button')
    assert.match(find('dialog').textContent, /Statusrevoked/)
    const alert = find('dialog [role=alert]').textContent
    assert.match(alert, /Save failed\. Record ID source\.Drafts are kept until you discard them or close this dialog\. Check the server record before retrying\./)
    assert.doesNotMatch(alert, /were not saved|details saved|Review the current values/)
    assert.equal(find(submitDetails).getAttribute('aria-disabled'), 'false')
    assert.equal(field.value, 'Later draft')
    assert.equal(writes.length, 2)
    assert.ok(document.activeElement === find('dialog [role=alert]'))
  })
}

test('ambiguous PUT checks the server without replaying and protects a newer version', async t => {
  const ui = setup(t, [record])
  let writes = 0
  ui.put = () => {
    writes++
    ui.certificates = [{ ...record, version: 2, inventory_owner: 'New team', service: 'Server edit' }]
    throw new Error('Connection lost')
  }
  await ui.render('/inventory')
  await click(details)
  await enterText('[name=service]', 'Local draft')
  await click(submitDetails)
  assert.equal(find('[name=service]').value, 'Local draft')
  assert.match(find('dialog form [role=alert]').textContent, /Server edit/)
  const notice = /Could not confirm the save\. Record ID source\.Drafts are kept until you discard them or close this dialog\. Check the server record before retrying\./
  assert.match(find('dialog').textContent, notice)
  assert.doesNotMatch(find('dialog').textContent, /were not saved|Inventory details saved/)
  await click(submitDetails)
  assert.equal(writes, 1)
  await click('dialog form button[type=button]')
  assert.equal(find('[name=service]').value, 'Server edit')
  assert.equal(find('[name=inventory_owner]').value, 'New team')
  assert.match(find('dialog [role=alert]').textContent, notice)
  assert.doesNotMatch(find('dialog').textContent, /Your draft is still|were not saved|Inventory details saved/)
  assert.equal(writes, 1)
  assert.equal(find(submitDetails).getAttribute('aria-disabled'), 'false')
  assert.equal(ui.inventoryReads, 2)
})

test('stale GET keeps saving blocked until retry confirms the version and preserves the focused draft', async t => {
  const ui = setup(t, [record])
  const saved = { ...record, inventory_owner: 'Team Saved', service: 'Mail', version: 2 }
  let writes = 0
  ui.put = () => {
    writes++
    return { data: { certificate: saved } }
  }
  await ui.render('/inventory')
  await click(details)
  await click(submitDetails)
  assert.match(find('dialog [role=alert]').textContent, /out of date/)
  await escapeDetails()
  await click(details)
  assert.match(find('dialog [role=alert]').textContent, /out of date/)
  assert.equal(find('[name=inventory_owner]').value, 'Team Saved')
  assert.equal(find('[name=service]').value, 'Mail')
  assert.equal(find(submitDetails).getAttribute('aria-disabled'), 'true')
  await enterText('[name=service]', 'Later draft')
  await click(submitDetails)
  const read = Promise.withResolvers()
  ui.get = () => read.promise
  await click('dialog [role=alert] button')
  const field = find('[name=service]')
  field.focus()
  const dialog = find('dialog')
  dialog.scrollTop = 100
  t.mock.method(dialog, 'getBoundingClientRect', () => ({ top: 16, bottom: 624 }))
  t.mock.method(field, 'getBoundingClientRect', () => ({ top: 110 - dialog.scrollTop, bottom: 154 - dialog.scrollTop }))
  await act(async () => read.resolve(pageOf([{ ...saved, status: 'expired' }])))
  assert.ok(document.activeElement === field)
  assert.equal(field.getBoundingClientRect().top, 24)
  assert.equal(field.value, 'Later draft')
  assert.equal(find(submitDetails).getAttribute('aria-disabled'), 'false')
  assert.equal(writes, 1)
  assert.equal(ui.inventoryReads, 3)
})

test('opening another record retires only the previous detail error without a request or focus loss', async t => {
  const ui = setup(t, [record])
  const other = { ...record, id: 'other', service: 'Batch' }
  let writes = 0
  let detailReads = 0
  ui.put = () => {
    writes++
    ui.get = () => pageOf([other])
    return { data: { certificate: { ...record, version: 2, service: 'Mail', unmatched_filters: ['service'] } } }
  }
  ui.detail = async () => { detailReads++; throw { response: { status: 503 } } }
  await ui.render('/inventory')
  await filterBy('details input', 'Batch')
  await click(details)
  await enterText('[name=service]', 'Mail')
  await click(submitDetails)
  await escapeDetails()
  assert.match(find('.error-panel').textContent, /Inventory loaded, but the record could not be refreshed/)
  const reads = ui.inventoryReads
  const opener = find('#inventory-details-other')
  opener.focus()
  await click('#inventory-details-other')
  assert.equal(find('.error-panel'), null)
  assert.equal(find('dialog [role=alert]'), null)
  await escapeDetails()
  assert.ok(document.activeElement === opener)
  assert.equal(find('.error-panel'), null)
  assert.equal(find('details input').value, 'Batch')
  assert.deepEqual([ui.inventoryReads, detailReads, writes], [reads, 1, 1])
  ui.get = async () => { throw new Error('Offline') }
  await filterBy('details input', 'New')
  assert.match(find('.error-panel').textContent, /Could not load the certificate inventory/)
})

for (const [key, selector, limit] of [
  ['q', '#search', 1024],
  ['service', 'details input', 256],
  ['owner', 'details label:nth-child(2) input', 256],
]) {
  test(`${key} keeps full Unicode input and queries only within ${limit} code points`, async t => {
    const ui = setup(t, [], 'viewer')
    const requests = []
    ui.get = (_, params) => { requests.push(params); return pageOf([]) }
    await ui.render('/inventory')
    const field = find(selector)
    assert.equal(field.hasAttribute('maxlength'), false)
    field.focus()
    const exact = '😀'.repeat(limit)
    await enterText(selector, exact)
    assert.equal(requests.at(-1)[key], exact)
    const before = requests.length
    const excess = '😀'.repeat(limit / 2) + '🚀' + '😀'.repeat(limit / 2)
    await enterText(selector, excess)
    assert.equal(field.value, excess)
    assert.ok(document.activeElement === field)
    assert.equal(field.getAttribute('aria-invalid'), 'true')
    assert.match(find('#filter-error').textContent, new RegExp(limit + ' Unicode code points'))
    assert.equal(find('.loading-area, .error-panel, .empty-state'), null)
    assert.equal(requests.length, before)
    const corrected = excess.slice(2)
    await enterText(selector, corrected)
    assert.equal(requests.length, before + 1)
    assert.equal(requests.at(-1)[key], corrected)
    assert.equal(find('#filter-error'), null)
    await enterText(selector, 'a'.repeat(limit + 1))
    assert.equal(requests.length, before + 1)
    await click('.inventory-filters .clear-filters')
    assert.equal(requests.at(-1)[key], '')
    assert.equal(find('#filter-error'), null)
  })
}

for (const name of ['inventory_owner', 'service']) {
  test(`${name} preserves stored astral text and validates a middle edit without truncating or writing excess`, async t => {
    const original = { ...record, inventory_owner: '😀'.repeat(256), service: '🚀'.repeat(256) }
    const ui = setup(t, [original])
    const writes = []
    ui.put = (_, body) => {
      writes.push(body)
      const certificate = { ...original, ...body, version: body.version + 1 }
      ui.certificates = [certificate]
      return { data: { certificate } }
    }
    await ui.render('/inventory')
    await click(details)
    const selector = '[name=' + name + ']'
    const field = find(selector)
    assert.equal(field.hasAttribute('maxlength'), false)
    assert.equal(field.value, original[name])
    await enterText(selector, '😀'.repeat(129))
    await click(submitDetails)
    assert.equal(writes[0][name], '😀'.repeat(129))
    const other = name === 'service' ? 'inventory_owner' : 'service'
    assert.equal(writes[0][other], original[other])
    const pasted = '😀'.repeat(64) + '🚀'.repeat(128) + '😀'.repeat(65)
    await enterText(selector, pasted)
    assert.equal(field.value, pasted)
    assert.equal(field.getAttribute('aria-invalid'), 'true')
    assert.match(find('#metadata-error').textContent, /256 Unicode code points/)
    await click(submitDetails)
    assert.ok(document.activeElement === field)
    assert.equal(writes.length, 1)
    const corrected = pasted.slice(0, 128) + pasted.slice(130)
    await enterText(selector, corrected)
    assert.equal(find('#metadata-error'), null)
    await click(submitDetails)
    assert.equal(writes.length, 2)
    assert.equal(writes[1][name], corrected)
    assert.equal(writes[1][other], original[other])
    await escapeDetails()
    await click(details)
    assert.equal(find(selector).value, corrected)
  })
}

for (const [label, selector] of [
  ['Search', '#search'],
  ['Service', 'details input'],
  ['Owner', 'details label:nth-child(2) input'],
]) {
  test(`${label} rejects an invisible BOM without a GET and Clear filters restores Inventory`, async t => {
    const ui = setup(t, [record], 'viewer')
    await ui.render('/inventory')
    find('details').open = true
    await enterText(selector, '\uFEFF')
    find('details').open = false
    const alert = find('#filter-error')
    assert.equal(alert.closest('details'), null)
    assert.ok(alert.textContent.includes(label))
    assert.match(alert.textContent, /invisible character \(U\+FEFF\).*Clear filters/)
    assert.equal(find(selector).getAttribute('aria-invalid'), 'true')
    assert.equal(find('.empty-state, .loading-area, .error-panel'), null)
    assert.equal(ui.inventoryReads, 1)
    const clear = '.inventory-filters .clear-filters'
    assert.equal(find(clear).disabled, false)
    await click(clear)
    assert.equal(ui.inventoryReads, 2)
    assert.equal(find(selector).value, '')
    assert.equal(find('#filter-error'), null)
    assert.equal(find(clear).disabled, true)
    assert.ok(find('#inventory-details-source'))
    assert.ok(document.activeElement === find('#search'))
  })
}

test('days left uses elapsed time across midnight with either the local clock or a server interval', t => {
  const { formatDaysLeft } = load('lib/utils.ts')
  const expiry = '2026-12-23T23:50:00+01:00'
  const midnightRead = Date.parse('2026-12-24T00:30:00+01:00')
  const day = 86_400_000
  let now
  t.mock.method(Date, 'now', () => now)
  for (const [remaining, expected] of [
    [day, '1 day'],
    [day - 1, 'Under 1 day'],
    [1, 'Under 1 day'],
    [0, 'Expired under 1 day ago'],
    [Date.parse(expiry) - midnightRead, 'Expired under 1 day ago'],
    [1 - day, 'Expired under 1 day ago'],
    [-day, 'Expired 1 day ago'],
  ]) {
    now = Date.parse(expiry) - remaining
    assert.equal(formatDaysLeft(expiry), expected)
    now += 3 * day
    assert.equal(formatDaysLeft(expiry, remaining), expected)
  }
})

for (const legacy of [false, true]) {
  test(`expiry stays fixed through Details until reread (${legacy ? 'legacy response' : 'server snapshot'})`, async t => {
    const expiry = Date.parse(server.not_after)
    let clock = expiry + (legacy ? -100 : 86_400_000)
    t.mock.method(Date, 'now', () => clock)
    const active = legacy ? server : { ...server, expiry_ms: 100 }
    const ui = setup(t, [active])
    await ui.render('/inventory')
    clock = expiry + 2 * 86_400_000
    find(details).focus()
    await click(details)
    assert.match(find('dialog').textContent, /StatusActive/)
    assert.equal(find('td[data-label="Days left"]').textContent, 'Under 1 day')
    assert.ok(find(revoke))
    assert.ok(find('tbody a'))
    assert.equal(find(archive), null)
    await escapeDetails()
    assert.ok(document.activeElement === find(details))
    assert.equal(ui.inventoryReads, 1)
    if (!legacy) clock = expiry - 86_400_000
    ui.certificates = [{ ...server, status: 'expired', expiry_ms: legacy ? undefined : 0 }]
    await click('thead button')
    await click(details)
    assert.match(find('dialog').textContent, /Statusexpired/i)
    assert.equal(find('td[data-label="Days left"]').textContent, legacy ? 'Expired 2 days ago' : 'Expired under 1 day ago')
    assert.ok(find(archive))
    assert.equal(find(revoke), null)
    assert.equal(find('tbody a'), null)
    assert.equal(ui.inventoryReads, 2)
    assert.deepEqual(ui.posts, [])
  })
}

for (const role of ['admin', 'viewer']) {
  test(`${role} archive actions use the server interval for unverified and revoked records`, async t => {
    const ui = setup(t, [
      { ...server, id: 'past', status: 'unverified', expiry_ms: -1 },
      { ...server, id: 'future', status: 'unverified', expiry_ms: 123 },
      { ...server, id: 'revoked', status: 'revoked', expiry_ms: 123 },
    ], role)
    await ui.render('/inventory')
    assert.equal(!!find('#inventory-archive-past'), role === 'admin')
    assert.equal(find('#inventory-archive-future'), null)
    assert.equal(!!find('#inventory-archive-revoked'), role === 'admin')
    assert.equal(find(revoke), null)
    assert.equal(find('tbody a'), null)
    assert.deepEqual(ui.posts, [])
  })
}

for (const [name, label] of [['inventory_owner', 'Owner'], ['service', 'Service']]) {
  test(`${label} rejects U+FEFF without a PUT and keeps both draft fields until corrected`, async t => {
    const ui = setup(t, [record], 'admin', 320)
    const writes = []
    ui.put = (_, body) => {
      writes.push(body)
      const certificate = { ...record, ...body, version: 2 }
      ui.certificates = [certificate]
      return { data: { certificate } }
    }
    await ui.render('/inventory')
    await click(details)
    const selector = '[name=' + name + ']'
    const other = name === 'service' ? 'inventory_owner' : 'service'
    await enterText('[name=' + other + ']', 'Other draft')
    for (const value of ['\uFEFF', 'Team\uFEFFAurora']) {
      await enterText(selector, value)
      find(submitDetails).focus()
      await click(submitDetails)
      const field = find(selector)
      assert.ok(document.activeElement === field)
      assert.equal(field.value, value)
      assert.equal(find('[name=' + other + ']').value, 'Other draft')
      assert.equal(field.getAttribute('aria-invalid'), 'true')
      assert.equal(field.getAttribute('aria-describedby'), 'metadata-error')
      assert.equal(find('#metadata-error').textContent, `${label} contains an invisible character (U+FEFF). Remove it before saving.`)
      assert.equal(writes.length, 0)
      assert.equal(ui.inventoryReads, 1)
    }
    await enterText(selector, 'Team\u200DAurora😀')
    assert.equal(find('#metadata-error'), null)
    await click(submitDetails)
    assert.equal(writes.length, 1)
    assert.equal(writes[0][name], 'Team\u200DAurora😀')
    assert.equal(writes[0][other], 'Other draft')
  })
}

test('stale versions stay blocked across other saves, filters and failed reads until a fresh GET', async t => {
  const other = { ...record, id: 'other' }
  const ui = setup(t, [record, other])
  const writes = []
  const saved = { ...record, version: 2, inventory_owner: 'Saved' }
  ui.put = (path, body) => {
    writes.push([path, body.version])
    const current = path.includes('/other/') ? other : record
    const certificate = { ...current, ...body, version: body.version + 1 }
    if (current === other) ui.certificates = [record, certificate]
    return { data: { certificate } }
  }
  await ui.render('/inventory')
  await click(details)
  await enterText('[name=inventory_owner]', 'Saved')
  await click(submitDetails)
  await escapeDetails()
  await click('#inventory-details-other')
  assert.equal(find(submitDetails).getAttribute('aria-disabled'), 'false')
  await click(submitDetails)
  assert.match(find('dialog [role=status]').textContent, /saved.*ID other/)
  await escapeDetails()
  ui.get = async () => { throw new Error('Offline') }
  await filterBy('#search', 'service')
  assert.ok(find('.error-panel'))
  ui.get = () => pageOf([record])
  await filterBy('#search', 'example')
  await click(details)
  assert.equal(find('[name=inventory_owner]').value, 'Saved')
  await click(submitDetails)
  ui.get = async () => { throw new Error('Offline') }
  await click('dialog [role=alert] button')
  await click(submitDetails)
  assert.equal(writes.length, 2)
  ui.get = () => pageOf([saved])
  await click('dialog [role=alert] button')
  assert.equal(writes.length, 2)
  assert.equal(find(submitDetails).getAttribute('aria-disabled'), 'false')
  await click(submitDetails)
  assert.deepEqual(writes, [['/api/certs/source/metadata', 1], ['/api/certs/other/metadata', 1], ['/api/certs/source/metadata', 2]])
})

for (const version of [1, 3]) {
  test(`PUT returning version ${version} instead of 2 requires verification and keeps the draft`, async t => {
    const ui = setup(t, [record])
    let writes = 0
    ui.put = () => {
      writes++
      return { data: { certificate: { ...record, version, service: 'Untrusted' } } }
    }
    await ui.render('/inventory')
    await click(details)
    await enterText('[name=service]', 'Draft')
    await click(submitDetails)
    assert.match(find('dialog [role=alert]').textContent, /Could not verify the returned record.*ID source/)
    assert.doesNotMatch(find('dialog').textContent, /Inventory details saved|Untrusted/)
    assert.equal(find('[name=service]').value, 'Draft')
    assert.deepEqual([writes, ui.inventoryReads], [1, 2])
  })
}

for (const name of ['inventory_owner', 'service']) {
  test(`Enter from ${name} keeps the invalid field and its error inside the dialog`, async t => {
    const ui = setup(t, [record])
    let writes = 0
    ui.put = () => { writes++ }
    await ui.render('/inventory')
    await click(details)
    const selector = '[name=' + name + ']'
    const field = find(selector)
    const dialog = find('dialog')
    field.focus()
    await enterText(selector, 'Team\uFEFFAurora')
    const error = find('#metadata-error')
    let bottom
    let start
    const rect = (top, height) => ({ top: top - dialog.scrollTop, bottom: top + height - dialog.scrollTop })
    t.mock.method(dialog, 'getBoundingClientRect', () => ({ top: 16, bottom }))
    t.mock.method(field, 'getBoundingClientRect', () => rect(start - (name === 'service' ? 52 : 136), 44))
    t.mock.method(error, 'getBoundingClientRect', () => rect(start, 60))
    for ([bottom, start] of [[624, 643], [828, 872], [752, 764]]) {
      dialog.scrollTop = 0
      await act(async () => {
        field.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
        // Happy DOM needs an explicit implicit submission for Enter.
        field.form.requestSubmit()
      })
      assert.ok(document.activeElement === field)
      assert.ok(field.getBoundingClientRect().top >= 24)
      assert.ok(error.getBoundingClientRect().bottom <= bottom - 8)
      assert.equal(field.value, 'Team\uFEFFAurora')
      assert.equal(writes, 0)
    }
  })
}

test('a session switch rejects the original editor on Enter and only a fresh B form saves', async t => {
  const ui = setup(t, [record, { ...record, id: 'other' }], 'admin', 320)
  const writes = []
  ui.put = (_, body) => {
    writes.push(body)
    if (body.expected_admin_id !== 22) throw { response: { status: 412 } }
    const certificate = { ...record, inventory_owner: body.inventory_owner, version: 2 }
    ui.certificates = [certificate]
    return { data: { certificate } }
  }
  await ui.render('/inventory')
  await click(details)
  const owner = find('[name=inventory_owner]')
  owner.focus()
  await enterText('[name=inventory_owner]', 'Draft A')
  await act(async () => owner.form.requestSubmit())
  const alert = find('dialog [role=alert]')
  assert.match(alert.textContent, /Account changed.*Reload Inventory/)
  assert.ok(document.activeElement === alert)
  assert.doesNotMatch(find('dialog').textContent, /details saved|Another administrator|Try again/)
  assert.equal(find(submitDetails), null)
  assert.equal(ui.inventoryReads, 1)
  assert.deepEqual(writes.map(body => body.expected_admin_id), [11])
  await escapeDetails()
  for (const selector of [details, '#inventory-details-other']) {
    assert.match(find('[role=alert]').textContent, /Account changed/)
    const opener = find(selector)
    opener.focus()
    await click(selector)
    assert.match(find('dialog [role=alert]').textContent, /Account changed.*Reload Inventory/)
    assert.equal(find('dialog form'), null)
    await escapeDetails()
    assert.ok(document.activeElement === opener)
  }
  assert.deepEqual([writes.length, ui.inventoryReads], [1, 1])
  ui.admin = { id: 22, role: 'admin' }
  await ui.render('/inventory', { reusePage: true })
  await click(details)
  assert.equal(find('[name=inventory_owner]').value, record.inventory_owner)
  await enterText('[name=inventory_owner]', 'Team B')
  await click(submitDetails)
  assert.match(find('dialog [role=status]').textContent, /details saved/)
  assert.deepEqual(writes.map(body => [body.expected_admin_id, body.inventory_owner]), [[11, 'Draft A'], [22, 'Team B']])
})

for (const role of ['admin', 'viewer']) {
  test('a change in the open tab to another ' + role + ' retires the original draft without a request', async t => {
    const ui = setup(t, [record])
    let writes = 0
    ui.put = () => { writes++ }
    await ui.render('/inventory')
    await click(details)
    await enterText('[name=service]', 'Draft A')
    ui.admin = { id: 22, role }
    await ui.render('/inventory', { reusePage: true })
    assert.match(find('dialog [role=alert]').textContent, /Account changed.*Reload Inventory/)
    assert.equal(find('dialog form'), null)
    assert.deepEqual([writes, ui.inventoryReads], [0, 1])
  })
}

for (const moveToClose of [false, true]) {
  test('412 removes Save and ' + (moveToClose ? 'preserves Close focus' : 'focuses the warning'), async t => {
    const ui = setup(t, [record])
    const pending = Promise.withResolvers()
    ui.put = () => pending.promise
    await ui.render('/inventory')
    await click(details)
    find(submitDetails).focus()
    await click(submitDetails)
    const close = find('dialog button[aria-label="Close dialog"]')
    if (moveToClose) close.focus()
    await act(async () => pending.reject({ response: { status: 412 } }))
    assert.equal(find(submitDetails), null)
    assert.ok(document.activeElement === (moveToClose ? close : find('dialog [role=alert]')))
    await escapeDetails()
    assert.ok(document.activeElement === find(details))
    assert.equal(ui.inventoryReads, 1)
  })
}

test('retry after a list failure also reads the missing record without repeating the save', async t => {
  const ui = setup(t, [record])
  const saved = { ...record, version: 2, service: 'Mail' }
  let writes = 0
  const reads = []
  ui.put = () => {
    writes++
    ui.offline = true
    return { data: { certificate: saved } }
  }
  const detail = Promise.withResolvers()
  ui.detail = path => { reads.push(path); return detail.promise }
  await ui.render('/inventory')
  await filterBy('details input', 'Web')
  await click(details)
  await enterText('[name=service]', 'Mail')
  await click(submitDetails)
  assert.equal(find('#refresh-error').textContent, 'Could not refresh Inventory. Try again refreshes Inventory without saving again.')
  const before = ui.inventoryReads
  ui.offline = false
  ui.certificates = []
  await click('dialog [role=alert] button')
  assert.deepEqual(reads, ['/api/certs/source'])
  assert.equal(find('#refresh-error').textContent, 'Refreshing Inventory…')
  await act(async () => detail.resolve({ data: { certificate: saved } }))
  assert.equal(ui.inventoryReads, before + 1)
  assert.equal(writes, 1)
  assert.equal(find('#refresh-error'), null)
})

for (const late of [false, true]) {
  test(`Inventory becomes read-only after ${late ? 'a late' : 'an immediate'} 412 until the correct account loads`, async t => {
    const ui = setup(t, [record, { ...csr, version: 0 },
      { ...record, id: 'expired', status: 'expired', expiry_ms: -1 },
      { ...record, id: 'revoked', status: 'revoked' }])
    const pending = Promise.withResolvers()
    ui.approve = true
    ui.put = () => pending.promise
    const actions = ['#inventory-renew-source', '#inventory-renew-device', '#inventory-revoke-source',
      '#inventory-revoke-device', '#inventory-archive-expired', '#inventory-archive-revoked']
    const checkActions = enabled => {
      for (const selector of actions) assert.equal(!!find(selector), enabled, selector)
    }
    await ui.render('/inventory')
    checkActions(true)
    await click(details)
    await click(submitDetails)
    if (late) {
      await escapeDetails()
      await click('#inventory-details-device')
      find('[name=service]').focus()
    }
    await act(async () => pending.reject({ response: { status: 412 } }))
    checkActions(false)
    if (late) assert.ok(document.activeElement === find('dialog [role=alert]'))
    assert.match(find('dialog [role=alert]').textContent, /Account changed.*read-only.*Reload Inventory/)
    assert.doesNotMatch(find('dialog').textContent, /Only administrators/)
    assert.equal(find('dialog form'), null)
    await escapeDetails()
    for (const id of ['source', 'device', 'expired', 'revoked']) {
      checkActions(false)
      assert.match(find('[role=alert]').textContent, /Account changed.*read-only/)
      await click('#inventory-details-' + id)
      assert.match(find('dialog [role=alert]').textContent, /Account changed.*read-only/)
      assert.doesNotMatch(find('dialog').textContent, /Only administrators/)
      assert.equal(find('dialog form'), null)
      await escapeDetails()
    }
    assert.equal(ui.prompt, undefined)
    assert.deepEqual(ui.posts, [])
    assert.equal(ui.inventoryReads, 1)
    ui.admin = { id: 22, role: 'admin' }
    await ui.render('/inventory', { reusePage: true })
    checkActions(true)
    assert.doesNotMatch(document.body.textContent, /Account changed/)
    await click(details)
    assert.ok(find(submitDetails))
  })
}

for (const timing of ['before leaving', 'in Archive', 'after returning']) {
  test(`412 received ${timing} protects the same auth object across Inventory remounts`, async t => {
    const ui = setup(t, [record, { ...record, id: 'old', status: 'revoked' }])
    const pending = Promise.withResolvers()
    ui.put = () => pending.promise
    const reject = () => act(async () => pending.reject({ response: { status: 412 } }))
    await ui.render('/inventory')
    await click(details)
    await click(submitDetails)
    await escapeDetails()
    if (timing === 'before leaving') await reject()
    await ui.render('/archive')
    if (timing === 'in Archive') {
      find('tbody button').focus()
      await reject()
      assert.ok(document.activeElement === find('[role=alert]'))
    }
    if (timing === 'after returning') {
      assert.doesNotMatch(document.body.textContent, /Account changed/)
      assert.match(find('tbody button').textContent, /Restore/)
    } else {
      assert.match(find('[role=alert]').textContent, /Account changed.*Restore to Inventory.*Reload/)
      assert.equal(find('tbody button'), null)
      await enterText('input[type=search]', 'service')
      assert.ok(find('tbody').textContent.includes(record.cn))
    }
    await ui.render('/inventory', { reusePage: true })
    if (timing === 'after returning') {
      find(archive).focus()
      await reject()
      assert.ok(document.activeElement === find('[role=alert]'))
    }
    assert.match(find('[role=alert]').textContent, /Account changed.*read-only/)
    assert.equal(find('tbody a, ' + revoke + ', ' + archive), null)
    await click(details)
    assert.equal(find('dialog form'), null)
    assert.match(find('dialog [role=alert]').textContent, /Account changed/)
    await escapeDetails()
    assert.deepEqual([ui.inventoryReads, ui.archiveReads, ui.posts.length], [2, 1, 0])
    ui.admin = { ...ui.admin }
    await ui.render('/inventory', { reusePage: true })
    assert.doesNotMatch(document.body.textContent, /Account changed/)
    assert.ok(find(revoke) && find(archive))
  })
}

for (const id of [11, 22]) {
  test(`a late 412 ignores a newly loaded identity with ID ${id}`, async t => {
    const ui = setup(t, [record])
    const pending = Promise.withResolvers()
    ui.put = () => pending.promise
    await ui.render('/inventory')
    await click(details)
    await click(submitDetails)
    await escapeDetails()
    await ui.render('/archive')
    ui.admin = { id, role: 'admin' }
    await ui.render('/inventory', { reusePage: true })
    await click(details)
    const field = find('[name=service]')
    field.focus()
    await enterText('[name=service]', 'Fresh draft')
    await act(async () => pending.reject({ response: { status: 412 } }))
    assert.ok(document.activeElement === field)
    assert.equal(field.value, 'Fresh draft')
    assert.ok(find(submitDetails) && find(revoke))
    assert.doesNotMatch(document.body.textContent, /Account changed/)
    assert.equal(ui.inventoryReads, 2)
  })
}

for (const target of [revoke, '#inventory-renew-source', details, '#search']) {
  test(`late 412 after Escape handles keyboard focus on ${target}`, async t => {
    const ui = setup(t, [record])
    const pending = Promise.withResolvers()
    ui.put = () => pending.promise
    await ui.render('/inventory')
    await click(details)
    await click(submitDetails)
    await escapeDetails()
    const control = find(target)
    control.focus()
    assert.ok(document.activeElement === control)
    await act(async () => pending.reject({ response: { status: 412 } }))
    assert.ok(document.activeElement === (control.isConnected ? control : find('[role=alert]')))
    assert.equal(ui.inventoryReads, 1)
    assert.deepEqual(ui.posts, [])
  })
}

for (const fresh of [false, true]) {
  test(`late metadata 412 in Archive preserves search focus with a ${fresh ? 'fresh' : 'stale'} identity`, async t => {
    const ui = setup(t, [record])
    const pending = Promise.withResolvers()
    ui.put = () => pending.promise
    ui.approve = true
    await ui.render('/inventory')
    await click(details)
    await click(submitDetails)
    await escapeDetails()
    if (fresh) ui.admin = { ...ui.admin }
    ui.certificates = [{ ...record, archived_at: record.created_at, has_retained_certificate: true }]
    await ui.render('/archive')
    const search = find('input[type=search]')
    search.focus()
    await enterText('input[type=search]', 'service')
    await act(async () => pending.reject({ response: { status: 412 } }))
    assert.ok(document.activeElement === search)
    assert.equal(search.value, 'service')
    assert.match(find('tbody button').textContent, /Download certificate/)
    assert.equal(!!find('[role=alert]'), !fresh)
    assert.equal(!!find('tbody .record-action'), fresh)
    assert.deepEqual([ui.inventoryReads, ui.archiveReads, ui.posts.length], [1, 1, 0])
    if (!fresh) {
      ui.admin = { id: 22, role: 'admin' }
      await ui.render('/archive', { reusePage: true })
    }
    assert.equal(find('[role=alert]'), null)
    await click('tbody .record-action')
    assert.deepEqual(ui.posts.map(post => post.path), ['/api/certs/source/restore'])
  })
}

for (const via of ['list', 'detail']) {
  for (const newer of [false, true]) {
    test(`archive conflict then 503 and restore via ${via} with ${newer ? 'newer' : 'same'} version keeps the draft`, async t => {
      const original = { ...record, status: 'expired', expiry_ms: -1 }
      const ui = setup(t, [via === 'detail' ? record : original])
      const archived = { ...original, archived_at: record.created_at }
      const restored = newer ? { ...original, version: 2, inventory_owner: 'Latest team' } : original
      const writes = []
      const reads = []
      ui.put = (_, body) => {
        writes.push(body)
        ui.offline = true
        throw { response: { status: 409, data: { certificate: archived } } }
      }
      await ui.render('/inventory')
      if (via === 'detail') await filterBy('#status', 'active')
      await click(details)
      await enterText('[name=service]', 'Local draft')
      await click(submitDetails)
      const feedback = find('dialog [role=alert]')
      assert.match(feedback.textContent, /not saved because this certificate was archived.*Could not refresh/)
      assert.doesNotMatch(feedback.textContent, /This record is in Archive/)
      const field = find('[name=service]')
      assert.equal(field.value, 'Local draft')
      assert.equal(field.readOnly, true)
      assert.equal(find(submitDetails), null)
      ui.offline = false
      ui.certificates = via === 'list' ? [restored] : []
      ui.detail = path => {
        reads.push(path)
        if (reads.length === 1) throw new Error('Offline')
        return { data: { certificate: restored } }
      }
      if (via === 'detail') {
        await click('dialog [role=alert] button')
        assert.match(feedback.textContent, /record could not be refreshed.*won’t repeat the save/)
        assert.doesNotMatch(feedback.textContent, /This record is in Archive/)
        assert.equal(find(submitDetails), null)
        assert.ok(document.activeElement === feedback.querySelector('button'))
      }
      await click('dialog [role=alert] button')
      assert.deepEqual(reads, via === 'list' ? [] : ['/api/certs/source', '/api/certs/source'])
      assert.ok(document.activeElement === feedback)
      assert.match(feedback.textContent, /not saved because this certificate was archived.*back in Inventory/)
      assert.doesNotMatch(feedback.textContent, /This record is in Archive|details saved/)
      if (via === 'detail') assert.match(feedback.textContent, /no longer matches the active status filter/)
      assert.ok(field === find('[name=service]'))
      assert.equal(field.value, 'Local draft')
      assert.equal(field.readOnly, false)
      assert.equal(find(submitDetails).getAttribute('aria-disabled'), String(newer))
      if (newer) {
        assert.match(find('dialog form [role=alert]').textContent, /Latest team/)
        await click(submitDetails)
        await click('dialog form button[type=button]')
        assert.equal(find('[name=inventory_owner]').value, 'Latest team')
        assert.equal(field.value, restored.service)
      }
      assert.equal(writes.length, 1)
      ui.put = (_, body) => {
        writes.push(body)
        ui.certificates = [{ ...restored, ...body, version: body.version + 1 }]
        return { data: { certificate: ui.certificates[0] } }
      }
      await click(submitDetails)
      assert.deepEqual(writes.map(body => body.version), [1, restored.version])
      assert.equal(writes[1].service, newer ? restored.service : 'Local draft')
    })
  }
}

test('retry confirms a still archived record without losing the draft or moving focus from Close', async t => {
  const original = { ...record, status: 'expired', expiry_ms: -1 }
  const archived = { ...original, archived_at: record.created_at }
  const ui = setup(t, [original])
  const detail = Promise.withResolvers()
  let writes = 0
  ui.put = () => {
    writes++
    ui.offline = true
    throw { response: { status: 409, data: { certificate: archived } } }
  }
  await ui.render('/inventory')
  await click(details)
  await enterText('[name=inventory_owner]', 'Unsaved team')
  await click(submitDetails)
  ui.offline = false
  ui.certificates = []
  ui.detail = () => detail.promise
  await click('dialog [role=alert] button')
  const close = find('dialog button[aria-label="Close dialog"]')
  close.focus()
  await act(async () => detail.resolve({ data: { certificate: archived } }))
  assert.ok(document.activeElement === close)
  assert.match(find('dialog [role=status]').textContent, /not saved because this certificate was archived.*This record is in Archive/)
  const field = find('[name=inventory_owner]')
  assert.equal(field.value, 'Unsaved team')
  assert.equal(field.readOnly, true)
  assert.equal(find(submitDetails), null)
  await act(async () => field.form.requestSubmit())
  assert.equal(writes, 1)
  assert.equal(ui.inventoryReads, 3)
})

for (const [page, field, value] of [
  ['/issue', '#cn', 'one.example.test'],
  ['/issue?renew=source', '#cn', 'two.example.test'],
  ['/sign-csr', '#csr_pem', 'synthetic-request'],
]) {
  test('operation recovery ' + page + ' uses GET only and isolates the next account', async t => {
    const ui = setup(t, [server], 'admin', 360)
    ui.networkFailure = true
    await ui.render(page)
    await enterText(field, value)
    await click('button[type=submit]')
    const key = ui.lastHeaders['Idempotency-Key']
    assert.match(key, /^ui\.[0-9a-f]{32}$/)
    assert.equal(ui.lastHeaders['X-Step-Session'], 'session')
    assert.match(document.body.textContent, /Outcome unknown\. Do not (issue|sign) again/)
    assert.equal(window.sessionStorage.length, 1)
    assert.equal(window.sessionStorage.getItem(window.sessionStorage.key(0)), key)
    await act(async () => find('form').dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true })))
    assert.equal(ui.posts.length, 1)
    ui.operation = { state: 'completed', key, serial: server.serial, certificate_id: server.id }
    await ui.render(page)
    assert.ok(document.body.textContent.includes(server.serial))
    assert.ok(find('a[href="/inventory?record=source"]'))
    assert.equal(document.activeElement, find('[aria-label="Signing status"]'))
    await act(async () => find('form').requestSubmit())
    assert.equal(ui.posts.length, 1)
    const reads = ui.statusReads
    ui.admin = { id: 12, role: 'admin', operation_scope: 'other', operation_session: 'other-session' }
    await ui.render(page)
    assert.ok(!document.body.textContent.includes(key))
    assert.equal(ui.statusReads, reads)
    assert.equal(ui.posts.length, 1)
  })
}

test('a late status read cannot replace the next operation or remove the open bundle', async t => {
  const ui = setup(t, [])
  ui.result = { certificate: server, download: { filename: 'example.zip' } }
  await ui.render('/issue')
  await enterText('#cn', server.cn)
  await click('button[type=submit]')
  const first = ui.lastHeaders['Idempotency-Key']
  await act(async () => [...document.querySelectorAll('button')].find(button => button.textContent === 'Start a new request').click())
  let release
  ui.operation = new Promise(resolve => { release = resolve })
  await click('[aria-label="Signing status"] button')
  assert.ok(find('#issued-certificate-title'))
  assert.match(document.body.textContent, /Save the bundle before leaving/)
  window.confirm = () => true
  ui.result = { certificate: failed, download: { filename: 'second.zip' } }
  await click('button[type=submit]')
  const second = ui.lastHeaders['Idempotency-Key']
  assert.notEqual(first, second)
  await act(async () => release({ key: first, state: 'unknown' }))
  assert.ok(document.body.textContent.includes(second))
  assert.ok(!document.body.textContent.includes(first))
  assert.ok(find('#issued-certificate-title'))
  assert.equal(ui.posts.length, 2)
})

test('a session changed in another tab cannot send the old decision', async t => {
  const ui = setup(t, [server])
  await ui.render('/issue?renew=source')
  ui.session = { operation_scope: 'different-account', operation_session: 'different-session' }
  await click('button[type=submit]')
  assert.equal(ui.refreshRequested, true)
  assert.deepEqual(ui.posts, [])
  assert.equal(window.sessionStorage.length, 0)
})

test('double submit during signing creates one request and exposes the number before the response', async t => {
  const ui = setup(t, [server])
  let release
  ui.postDelay = new Promise(resolve => { release = resolve })
  ui.result = { certificate: failed, download: { filename: 'example.zip' } }
  await ui.render('/issue?renew=source')
  await act(async () => {
    for (let n = 0; n < 2; n++) find('form').dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }))
  })
  assert.equal(ui.posts.length, 1)
  assert.ok(document.body.textContent.includes(ui.lastHeaders['Idempotency-Key']))
  assert.match(document.body.textContent, /Processing.*Check status/)
  await act(async () => release())
  assert.ok(find('#issued-certificate-title'))
  assert.equal(ui.posts.length, 1)
})

async function openSigningResult(t) {
  const ui = setup(t, [server], 'admin', 320, true)
  ui.result = { certificate: server, download: { filename: 'example.zip' } }
  await ui.render('/issue')
  await enterText('#cn', server.cn)
  await click('button[type=submit]')
  assert.ok(find('#issued-certificate-title'))
  return ui
}

test('signing gate locks an open bundle during verification, preserves it for the same owner and clears it on 401', async t => {
  const ui = await openSigningResult(t)
  const bundle = find('#issued-certificate-title')
  let resolve
  ui.me = () => new Promise(done => { resolve = done })
  await click('[aria-label="Signing status"] button')
  assert.ok(bundle.closest('[hidden][inert]'))
  ui.admin = { ...ui.admin, operation_session: 'renewed' }
  ui.me = undefined
  await act(async () => resolve({ authenticated: true, admin: ui.admin, ...ui.admin }))
  assert.equal(find('#issued-certificate-title'), bundle)
  assert.equal(bundle.closest('[hidden]'), null)
  assert.match(document.body.textContent, /Save the bundle before leaving/)
  ui.me = async () => { throw { isAxiosError: true, response: { status: 401 } } }
  await click('[aria-label="Signing status"] button')
  assert.equal(find('#issued-certificate-title'), null)
  assert.match(document.body.textContent, /Sign in/)
  assert.equal(ui.posts.length, 1)
})

for (const next of ['viewer', 'account', '401']) {
  test('signing gate on return handles SSO uncertainty then ' + next, async t => {
    const ui = await openSigningResult(t)
    const bundle = find('#issued-certificate-title')
    ui.me = async () => { throw { response: { status: 503, data: { code: 'sso_unavailable' } } } }
    await click('[aria-label="Signing status"] button')
    ui.me = undefined
    assert.ok(bundle.closest('[hidden][inert]'))
    await click('main[role=status] button')
    assert.equal(find('#issued-certificate-title'), bundle)
    assert.equal(bundle.closest('[hidden]'), null)
    if (next === '401') ui.me = async () => { throw { isAxiosError: true, response: { status: 401 } } }
    else if (next === 'viewer') ui.admin = { ...ui.admin, role: 'viewer', operation_scope: '' }
    else ui.admin = { ...ui.admin, id: 22, operation_scope: 'other', operation_session: 'other' }
    await act(async () => window.dispatchEvent(new window.Event('pageshow')))
    assert.equal(find('#issued-certificate-title'), null)
    assert.ok(!document.body.textContent.includes(ui.lastHeaders['Idempotency-Key']))
    assert.equal(ui.posts.length, 1)
  })
}

for (const stage of ['POST', 'GET']) {
  test('signing gate discards late ' + stage + ' after account change', async t => {
    const ui = setup(t, [server], 'admin', 320, true)
    let release
    const delay = new Promise(resolve => { release = resolve })
    ui.result = { certificate: server, download: { filename: 'example.zip' } }
    if (stage === 'POST') ui.postDelay = delay
    await ui.render('/issue')
    await enterText('#cn', server.cn)
    await click('button[type=submit]')
    const key = ui.lastHeaders['Idempotency-Key']
    if (stage === 'GET') {
      ui.operation = delay
      await click('[aria-label="Signing status"] button')
    }
    ui.admin = { ...ui.admin, id: 33, operation_scope: 'next', operation_session: 'next' }
    await act(async () => window.dispatchEvent(new window.Event('pageshow')))
    await act(async () => release({ key, state: 'completed', serial: server.serial, certificate_id: server.id }))
    assert.equal(find('#issued-certificate-title'), null)
    assert.equal(find('#cn').value, '')
    assert.ok(!document.body.textContent.includes(key))
    assert.ok(!document.body.textContent.includes(server.serial))
    assert.equal(ui.posts.length, 1)
  })
}

test('oversized CSR with an explicit refusal can be corrected', async t => {
  const ui = setup(t, [])
  ui.problem = { status: 413, headers: { 'x-step-operation': 'rejected' }, data: { error: 'Request body too large' } }
  await ui.render('/sign-csr')
  await enterText('#csr_pem', 'synthetic-request')
  await click('button[type=submit]')
  assert.match(document.body.textContent, /Signing did not start.*too large/)
  assert.equal(window.sessionStorage.length, 0)
  assert.equal(find('button[type=submit]').disabled, false)
  assert.equal(ui.posts.length, 1)
})

function sessionChannel(t) {
  const original = globalThis.BroadcastChannel
  let channel
  globalThis.BroadcastChannel = class {
    constructor(name) { if (name === 'step-ui-session') channel = this }
    close() {}
  }
  t.after(() => { globalThis.BroadcastChannel = original })
  return () => channel.onmessage()
}

test('signing gate handles a second-tab login without losing the open files or replaying a decision', async t => {
  const broadcast = sessionChannel(t)
  const ui = await openSigningResult(t)
  const bundle = find('#issued-certificate-title')
  const key = ui.lastHeaders['Idempotency-Key']
  let stale
  ui.me = () => new Promise(resolve => { stale = resolve })
  await act(async () => broadcast())
  assert.ok(bundle.closest('[hidden][inert]'))
  ui.me = undefined
  ui.admin = { ...ui.admin, operation_session: 'second-login' }
  ui.operation = { key, state: 'completed', certificate_id: server.id, serial: server.serial }
  await act(async () => broadcast())
  await act(async () => stale({ authenticated: true, admin: { role: 'viewer' } }))
  assert.equal(find('#issued-certificate-title'), bundle)
  assert.equal(bundle.closest('[hidden]'), null)
  assert.ok(find('a[href="/inventory?record=source"]'))
  assert.match(document.body.textContent, /Save the bundle before leaving/)
  assert.equal(ui.posts.length, 1)
})

for (const page of ['/issue', '/issue?renew=source', '/sign-csr']) {
  test('signing gate keeps a delayed response for the same owner and requires a new decision on ' + page, async t => {
    const broadcast = sessionChannel(t)
    const ui = setup(t, [server], 'admin', 320, true)
    const csr = page === '/sign-csr'
    let release
    ui.postDelay = new Promise(resolve => { release = resolve })
    ui.settings = { retain_certificates: true }
    ui.result = csr
      ? { certificate: server, cert_pem: 'synthetic public result', chain_pem: '' }
      : { certificate: server, download: { filename: 'example.zip', data: 'YWJj', mime_type: 'application/zip' } }
    await ui.render(page)
    await enterText(csr ? '#csr_pem' : '#cn', csr ? 'synthetic request' : server.cn)
    await click('button[type=submit]')
    const key = ui.lastHeaders['Idempotency-Key']
    ui.admin = { ...ui.admin, operation_session: 'renewed' }
    ui.operation = { key, state: 'completed', certificate_id: server.id, serial: server.serial }
    await act(async () => broadcast())
    assert.ok(find('a[href="/inventory?record=source"]'))
    assert.match(document.body.textContent, /Keep this page open/)
    assert.doesNotMatch(document.body.textContent, /Start a new request/)
    await act(async () => release())
    assert.ok(document.body.textContent.includes(key))
    if (csr) {
      assert.match(document.body.textContent, /synthetic public result/)
      assert.doesNotMatch(document.body.textContent, /Download the signed files before leaving/)
    } else {
      assert.match(document.body.textContent, /Save the bundle before leaving/)
      t.mock.method(window.HTMLAnchorElement.prototype, 'click', () => {})
      await click('section[aria-labelledby="issued-certificate-title"] button')
      assert.match(document.body.textContent, /Bundle download started/)
    }
    await act(async () => find('form').requestSubmit())
    assert.equal(ui.posts.length, 1)
    assert.equal(ui.lastHeaders['Idempotency-Key'], key)
    await act(async () => [...document.querySelectorAll('button')].find(button => button.textContent === 'Start a new request').click())
    await click('button[type=submit]')
    assert.equal(ui.posts.length, 2)
    assert.notEqual(ui.lastHeaders['Idempotency-Key'], key)
    assert.equal(ui.lastHeaders['X-Step-Session'], 'renewed')
  })
}

test('signing gate rejects a delayed bundle after loss of the admin role', async t => {
  const broadcast = sessionChannel(t)
  const ui = setup(t, [server], 'admin', 320, true)
  let release
  ui.postDelay = new Promise(resolve => { release = resolve })
  ui.result = { certificate: server, download: { filename: 'private.zip' } }
  await ui.render('/issue')
  await enterText('#cn', server.cn)
  await click('button[type=submit]')
  ui.admin = { ...ui.admin, role: 'viewer', operation_scope: '' }
  await act(async () => broadcast())
  await act(async () => release())
  assert.equal(find('#issued-certificate-title'), null)
  assert.ok(!document.body.textContent.includes(ui.lastHeaders['Idempotency-Key']))
  assert.equal(ui.posts.length, 1)
})

for (const status of [401, 503]) {
  test('PR45 stale /me ' + status + ' after successful renewal leaves the same bundle usable', async t => {
    const broadcast = sessionChannel(t)
    const ui = await openSigningResult(t)
    const bundle = find('#issued-certificate-title')
    let reject
    ui.me = () => new Promise((_, fail) => { reject = fail })
    await act(async () => broadcast())
    assert.ok(bundle.closest('[hidden][inert]'))
    ui.admin = { ...ui.admin, operation_session: 'renewed' }
    ui.me = undefined
    ui.operation = { key: ui.lastHeaders['Idempotency-Key'], state: 'completed', certificate_id: server.id, serial: server.serial }
    await act(async () => broadcast())
    assert.equal(bundle.closest('[hidden]'), null)
    await act(async () => reject({ response: { status, data: status === 503 ? { code: 'sso_unavailable' } : {} } }))
    assert.ok(find('#issued-certificate-title') === bundle, 'stale response removed the bundle')
    assert.ok(!bundle.closest('[hidden],[inert]'), 'stale response locked the bundle')
    assert.equal(ui.posts.length, 1)
  })
}

for (const state of ['inventory_failed', 'completed']) {
  test('PR45 CSR ' + state + ' survives session renewal and a failed status read only for its own operation', async t => {
    const broadcast = sessionChannel(t)
    const ui = setup(t, [], 'admin', 320, true)
    if (state === 'inventory_failed') ui.problem = { status: 500, data: { code: state, serial: server.serial } }
    else ui.result = { certificate: server, cert_pem: 'synthetic public result', chain_pem: '' }
    await ui.render('/sign-csr')
    await enterText('#csr_pem', 'synthetic request')
    await click('button[type=submit]')
    const region = () => find('[aria-label="Signing status"]')
    function assertResult() {
      assert.ok(region().textContent.includes(server.serial), 'lost confirmed serial')
      if (state === 'inventory_failed') {
        assert.match(region().textContent, /Check Operations.*CSR creator/)
        assert.doesNotMatch(region().textContent, /revoke/i)
      }
      else assert.ok(region().querySelector('a[href="/inventory?record=source"]'))
    }
    assertResult()
    ui.statusError = new Error('synthetic outage')
    ui.admin = { ...ui.admin, operation_session: 'renewed' }
    await act(async () => broadcast())
    assert.match(region().textContent, /Could not verify the status/)
    assertResult()
    const slot = window.sessionStorage.key(0)
    assert.equal(window.sessionStorage.getItem(slot), ui.lastHeaders['Idempotency-Key'])
    window.sessionStorage.setItem(slot, 'ui.another')
    ui.admin = { ...ui.admin, operation_session: 'next' }
    await act(async () => broadcast())
    assert.ok(!region().textContent.includes(server.serial))
    assert.equal(region().querySelector('a[href="/inventory?record=source"]'), null)
    assert.ok(!document.body.textContent.includes("synthetic public result"))
    assert.equal(ui.posts.length, 1)
  })
}

async function storageOutage(t, delayed = false) {
  const broadcast = sessionChannel(t)
  const ui = setup(t, [server], 'admin', 320, true)
  let release
  if (delayed) ui.postDelay = new Promise(resolve => { release = resolve })
  ui.result = { certificate: server, download: { filename: 'example.zip', data: 'YWJj', mime_type: 'application/zip' } }
  await ui.render('/issue')
  await enterText('#cn', server.cn)
  await click('button[type=submit]')
  assert.equal(ui.posts[0].body.terminal_download, false)
  const key = ui.lastHeaders['Idempotency-Key']
  const slot = window.sessionStorage.key(0)
  ui.operation = { key, state: 'completed', certificate_id: server.id, serial: server.serial }
  const storage = window.sessionStorage
  const read = t.mock.fn(() => {
    throw new window.DOMException('Storage unavailable', 'SecurityError')
  })
  const access = t.mock.getter(window, 'sessionStorage', () => ({
    getItem: read, setItem: storage.setItem.bind(storage), removeItem: storage.removeItem.bind(storage),
  }))
  const renew = async (operation_session, changes = {}) => {
    ui.admin = { ...ui.admin, operation_session, ...changes }
    await act(async () => broadcast())
  }
  await renew('during-outage')
  assert.ok(read.mock.callCount() > 0)
  return { ui, renew, release, key, slot, restore: () => access.mock.restore() }
}

for (const delayed of [false, true]) {
  test('storage outage preserves the original ' + (delayed ? 'in-flight' : 'open') + ' bundle until storage recovers', async t => {
    const { ui, renew, release, key, slot, restore } = await storageOutage(t, delayed)
    if (delayed) await act(async () => release())
    const bundle = find('#issued-certificate-title')
    assert.ok(bundle, 'lost the original bundle after getItem threw')
    assert.ok(!bundle.closest('[hidden],[inert]'))
    assert.match(document.body.textContent, /Save the bundle before leaving/)
    assert.ok(document.body.textContent.includes(key))
    assert.ok(document.body.textContent.includes(server.serial))
    assert.ok(find('a[href="/inventory?record=source"]'))
    let downloaded
    t.mock.method(window.URL, 'createObjectURL', blob => { downloaded = blob; return 'blob:synthetic' })
    t.mock.method(window.HTMLAnchorElement.prototype, 'click', () => {})
    await click('section[aria-labelledby="issued-certificate-title"] button')
    assert.equal(await downloaded.text(), 'abc')
    const start = () => [...document.querySelectorAll('button')].find(button => button.textContent === 'Start a new request')
    await act(async () => start()?.click())
    await act(async () => find('form').requestSubmit())
    assert.equal(ui.posts.length, 1)
    assert.equal(find('#issued-certificate-title'), bundle)
    restore()
    assert.equal(window.sessionStorage.length, 1)
    assert.equal(window.sessionStorage.getItem(slot), key)
    await renew('recovered')
    assert.equal(find('#issued-certificate-title'), bundle)
    assert.equal(start().disabled, false)
    await act(async () => start().click())
    assert.equal(find('button[type=submit]').disabled, false)
    assert.notEqual(find('button[type=submit]').textContent, 'Check status')
    assert.equal(ui.posts.length, 1)
  })
}

for (const boundary of ['role', 'owner', 'CA', 'form', 'different key', 'missing key', 'verification']) {
  test('storage outage protects the prior result across ' + boundary, async t => {
    const { ui, renew, restore, slot, key } = await storageOutage(t)
    if (boundary === 'verification') {
      ui.me = async () => { throw new Error('Verification unavailable') }
      await renew('uncertain')
      assert.ok(find('#issued-certificate-title')?.closest('[hidden][inert]'))
    } else {
      if (boundary === 'form') await ui.render('/sign-csr')
      else if (boundary === 'role') await renew('viewer', { role: 'viewer', operation_scope: '' })
      else if (boundary === 'owner') await renew('other', { id: 12, operation_scope: 'other-owner' })
      else if (boundary === 'CA') await renew('changed', { operation_scope: 'other-ca' })
      else {
        restore()
        if (boundary === 'different key') window.sessionStorage.setItem(slot, 'ui.different')
        else window.sessionStorage.removeItem(slot)
        ui.statusError = new Error('Missing result')
        await renew('readable')
      }
      assert.equal(find('#issued-certificate-title'), null)
      assert.ok(!document.body.textContent.includes(key))
      assert.ok(!document.body.textContent.includes(server.serial))
    }
    assert.equal(ui.posts.length, 1)
  })
}

test('Operations keeps previous and new serials distinct and submits one versioned local decision', async t => {
  const ui = setup(t, [], 'admin', 390)
  const entry = { id: 'case', key: 'example', kind: 'renew', version: 'v1', state: 'inventory_failed',
    serial: server.serial, previous_serial: failed.serial, evidence: 'verified_leaf', repairable: true }
  ui.journal = { operations: [entry], repairs_enabled: true }
  await ui.render('/inventory/operations')
  assert.match(find('summary').textContent, new RegExp('New serial ' + server.serial + 'Original serial ' + failed.serial))
  assert.equal(find('fieldset button').disabled, true)
  await act(async () => {
    find('select').value = 'audit_failure'
    find('select').dispatchEvent(new window.Event('change', { bubbles: true }))
  })
  await click('input[type=checkbox]')
  ui.journal.operations = [{ ...entry, reconciled: true, repairable: false, state: 'delivery_failed' }]
  await act(async () => { find('fieldset button').click(); find('fieldset button').click() })
  assert.deepEqual(ui.posts, [{ path: '/api/operations/case/reconcile', body: {
    version: 'v1', evidence: 'verified_leaf', confirm: true, reason: 'audit_failure',
  } }])
  assert.equal(ui.lastHeaders['X-Step-Session'], 'session')
  assert.match(find('summary').textContent, /Reconciled/)
  assert.equal(find('fieldset'), null)
})

test('Operations cannot carry a decision across a session or offer repair without proof', async t => {
  const ui = setup(t, [])
  ui.journal = { operations: [{ id: 'case', key: 'example', kind: 'issue', state: 'unknown', repairable: false }], repairs_enabled: false }
  await ui.render('/inventory/operations')
  assert.match(document.body.textContent, /Check with CA/)
  assert.equal(find('fieldset'), null)
  ui.admin.role = 'viewer'
  await ui.render('/inventory/operations', { reusePage: true })
  assert.equal(find('summary'), null)
  assert.equal(ui.posts.length, 0)
})

test('Check status replaces the stale Inventory failure with the reconciliation result', async t => {
  const ui = setup(t, [server])
  ui.problem = { status: 500, data: { code: 'inventory_failed', serial: failed.serial } }
  await ui.render('/issue?renew=source')
  await click('button[type=submit]')
  assert.match(find('[role=alert]').textContent, /Check Operations.*Do not retry/)
  ui.operation = { key: ui.lastHeaders['Idempotency-Key'], state: 'delivery_failed', reconciled: true,
    serial: failed.serial, certificate_id: failed.id }
  await click('[aria-label="Signing status"] button')
  assert.match(document.body.textContent, /Metadata restored in Inventory.*bundle is unavailable/)
  assert.doesNotMatch(document.body.textContent, /could not be saved to Inventory|directly at the CA/)
})

test('revocation sends the UI key with the session that opened the decision', async t => {
  const ui = setup(t, [server])
  await ui.render('/inventory')
  ui.approve = true
  globalThis.confirm = () => { ui.admin.operation_session = 'other'; return true }
  await click(revoke)
  assert.equal(ui.lastHeaders['X-Step-Session'], 'session')
  assert.match(ui.lastHeaders['Idempotency-Key'], /^ui\.[a-f0-9]{32}$/)
})

for (const [page, form] of [['/issue', 'issue'], ['/issue?renew=source', 'renew:source'], ['/sign-csr', 'csr']]) {
  for (const conflict of [false, true]) {
    test('restored ' + form + (conflict ? ' conflicting' : ' unknown') + ' serial stays unverified', async t => {
      const ui = setup(t, [server])
      const key = 'ui.unverified'
      window.sessionStorage.setItem(JSON.stringify(['step-ui-operation', 'scope', form]), key)
      ui.operation = { key, state: conflict ? 'inventory_failed' : 'unknown', serial: failed.serial, serial_conflict: conflict }
      await ui.render(page)
      const region = find('[aria-label="Signing status"]')
      assert.match(region.textContent, /Unverified serial 9876543210/)
      assert.doesNotMatch(region.textContent, /Signed certificate serial|Replacement serial|revoke the new serial|Signature confirmed|Issuance confirmed/i)
      if (conflict) assert.match(region.textContent, /Serial conflict/)
      assert.equal(ui.posts.length, 0)
    })
  }
}

test('disputed inventory serial has no reissue or revoke decision', async t => {
  const ui = setup(t, [{ ...failed, serial_conflict: true }])
  await ui.render('/inventory')
  assert.match(document.body.textContent, /Serial conflict/)
  assert.equal(find(revoke), null)
  assert.equal(find('#inventory-renew-replacement'), null)
  assert.doesNotMatch(document.body.textContent, /Revoke this serial promptly/)
})

for (const page of ['/issue', '/issue?renew=source', '/sign-csr']) {
  const csr = page === '/sign-csr'
  for (const state of csr ? ['completed'] : ['completed', 'delivery_failed']) {
    test('serial conflict survives delayed ' + state + ' on ' + page, async t => {
      const broadcast = sessionChannel(t)
      const ui = setup(t, [server], 'admin', 320, true)
      let release
      ui.postDelay = new Promise(resolve => { release = resolve })
      if (state === 'delivery_failed') ui.problem = { status: 500, data: {
        code: state, certificate: failed, error: 'Revoke this serial in Inventory before trying again.',
      } }
      else ui.result = csr
        ? { certificate: failed, cert_pem: 'synthetic public result', chain_pem: '' }
        : { certificate: failed, download: { filename: 'example.zip', data: 'YWJj', mime_type: 'application/zip' } }
      await ui.render(page)
      await enterText(csr ? '#csr_pem' : '#cn', csr ? 'synthetic request' : server.cn)
      await click('button[type=submit]')
      const key = ui.lastHeaders['Idempotency-Key']
      ui.operation = { key, state, serial: failed.serial, serial_conflict: true }
      await click('[aria-label="Signing status"] button')
      const warned = () => {
        assert.match(find('[aria-label="Signing status"] [role=alert]').textContent, /Serial conflict/)
        assert.match(document.body.textContent, /Unverified serial 9876543210/)
        assert.doesNotMatch(document.body.textContent, /revoke (the|this|your)|before revoking|Installation Instructions|Install and test|successfully|Replacement certificate issued|Start a new request|Key bundle unavailable|Issuance confirmed/i)
        assert.deepEqual(ui.successes, [])
        assert.deepEqual(ui.errors, [])
      }
      warned()
      ui.operation = { key, state, serial: failed.serial }
      ui.admin = { ...ui.admin, operation_session: 'renewed' }
      await act(async () => broadcast())
      await act(async () => release())
      warned()
      await click('[aria-label="Signing status"] button')
      warned()
      await act(async () => find('form').requestSubmit())
      assert.equal(ui.posts.length, 1)
      assert.equal(window.sessionStorage.length, 1)
      assert.equal(window.sessionStorage.getItem(window.sessionStorage.key(0)), key)
      if (state === 'completed') {
        assert.match(document.body.textContent, /Serial conflict. Save the (bundle|files) securely/)
        assert.match(document.body.textContent, /Save the bundle before leaving|Download the signed files before leaving/)
        const download = t.mock.method(window.HTMLAnchorElement.prototype, 'click', () => {})
        t.mock.method(window.URL, 'createObjectURL', () => 'blob:synthetic')
        await act(async () => [...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Download Certificate')).click())
        assert.equal(download.mock.callCount(), 1)
        warned()
      } else assert.equal(find('#issued-certificate-title'), null)
      ui.admin = { ...ui.admin, id: 33, operation_scope: 'next', operation_session: 'next' }
      await act(async () => broadcast())
      assert.doesNotMatch(document.body.textContent, /Serial conflict|Download Certificate|synthetic public result/)
    })
  }
}

async function pendingSigningRead(t, page, result, known = false) {
  const broadcast = sessionChannel(t)
  const ui = setup(t, [server, failed], 'admin', 320, true)
  const csr = page === '/sign-csr'
  const post = Promise.withResolvers()
  const read = Promise.withResolvers()
  ui.postDelay = post.promise
  ui.operation = read.promise
  ui.successes.push('Independent notification')
  if (result === 'delivery_failed') ui.problem = { status: 500, data: { code: result, certificate: failed } }
  else if (result === 'lost alias') ui.networkFailure = true
  else if (result === '502 alias' || result === '504 alias') ui.problem = { status: Number(result.slice(0, 3)), data: 'Gateway response' }
  else if (result === 'unrecognized alias') ui.result = { message: 'Gateway response' }
  else if (result === 'invalid operation alias') ui.result = { operation: { key: 'untrusted', state: 'unexpected' } }
  else if (result === 'Step UI 502') ui.problem = {
    status: 502, headers: { 'x-step-operation': 'unknown' },
    data: { code: 'unknown', serial: failed.serial, error: 'Unverified certificate. Check Operations and verify with the CA. Do not retry or revoke by this number.' },
  }
  else if (result === 'alias') ui.result = { operation: { key: 'original', state: 'completed', serial: failed.serial } }
  else ui.result = csr
    ? { certificate: failed, cert_pem: 'synthetic public result', chain_pem: '' }
    : { certificate: failed, download: { filename: 'example.zip', data: 'YWJj', mime_type: 'application/zip' } }
  await ui.render(page)
  await enterText(csr ? '#csr_pem' : '#cn', csr ? 'synthetic request' : server.cn)
  await click('button[type=submit]')
  const local = ui.lastHeaders['Idempotency-Key']
  const key = result.endsWith('alias') ? 'original' : local
  if (known) {
    ui.operation = { key, state: 'processing' }
    await click('[aria-label="Signing status"] button')
    assert.ok(ui.statusHeaders['Idempotency-Key'] === local)
    ui.operation = read.promise
  }
  await click('[aria-label="Signing status"] button')
  assert.equal(ui.statusReads, known ? 2 : 1)
  assert.ok(local && ui.statusHeaders['Idempotency-Key'] === (known ? key : local))
  assert.ok(ui.admin.operation_session && ui.statusHeaders['X-Step-Session'] === ui.admin.operation_session &&
    ui.statusHeaders['X-Step-Session'] === ui.lastHeaders['X-Step-Session'])
  if (result.endsWith('alias')) assert.ok(local !== key)
  await act(async () => post.resolve())
  return { ui, broadcast, key, resolve: changes => act(async () => read.resolve({
    key, state: 'completed', serial: failed.serial, serial_conflict: true, ...changes,
  })) }
}

for (const page of ['/issue', '/issue?renew=source', '/sign-csr']) {
  const uncertain = ['lost alias', '502 alias', '504 alias', 'unrecognized alias', 'invalid operation alias']
  for (const result of ['completed', 'alias', ...uncertain, ...(page === '/sign-csr' ? [] : ['delivery_failed'])]) {
    test('late conflict GET after ' + result + ' POST on ' + page, async t => {
      const { ui, resolve, key } = await pendingSigningRead(t, page, result)
      if (result === 'completed') assert.equal(ui.successes.length, 2)
      await resolve(uncertain.includes(result) ? { state: 'inventory_failed' } : {})
      assert.equal(ui.posts.length, 1)
      assert.equal(ui.statusReads, 1)
      const check = () => {
        assert.ok(find('[aria-label="Signing status"]').textContent.includes('Serial conflict'))
        assert.deepEqual(ui.successes, ['Independent notification'])
        if (uncertain.includes(result)) {
          assert.equal(find('[aria-label="Signing status"] code').textContent, key)
          assert.doesNotMatch(document.body.textContent, /Download Certificate|Download Chain|Save the bundle|Signature confirmed|try again/i)
          assert.equal(ui.downloadReads, 0)
          assert.deepEqual(ui.errors, [])
        }
        assert.doesNotMatch(document.body.textContent, /revoke (the|this|your)|before revoking|Installation Instructions|Install and test|successfully|Replacement certificate issued|Start a new request|Key bundle unavailable|Issuance confirmed/i)
      }
      check()
      ui.operation = { key, state: 'completed', serial: failed.serial }
      await click('[aria-label="Signing status"] button')
      check()
      assert.equal(ui.statusReads, 2)
      if (result === 'completed') {
        const download = t.mock.method(window.HTMLAnchorElement.prototype, 'click', () => {})
        t.mock.method(window.URL, 'createObjectURL', () => 'blob:synthetic')
        await act(async () => [...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Download Certificate')).click())
        assert.equal(download.mock.callCount(), 1)
      }
      assert.equal(ui.posts.length, 1)
    })
  }
}

for (const result of ['completed', 'lost alias', '502 alias', 'alias']) {
  const boundaries = result === 'alias' ? ['wrong key'] : ['ordinary', 'operation', 'owner', 'role', 'session', 'CA', 'form',
    ...(result === 'completed' ? ['wrong key'] : ['new read', 'renewal target'])]
  for (const boundary of boundaries) {
    test('late signing GET after ' + result + ' remains isolated across ' + boundary, async t => {
      const page = boundary === 'renewal target' ? '/issue?renew=source' : '/issue'
      const { ui, broadcast, resolve, key } = await pendingSigningRead(t, page, result)
      ui.operation = { key, state: 'completed', serial: failed.serial }
      if (boundary === 'new read') await click('[aria-label="Signing status"] button')
      else if (boundary === 'renewal target') await ui.render('/issue?renew=replacement', { reusePage: true })
      else if (boundary === 'form') await ui.render('/sign-csr')
      else if (boundary === 'operation') {
        window.sessionStorage.setItem(window.sessionStorage.key(0), 'different')
        ui.operation = { key: 'different', state: 'unknown' }
      }
      if (!['ordinary', 'wrong key', 'form', 'new read', 'renewal target'].includes(boundary)) {
        ui.admin = { ...ui.admin, operation_session: 'renewed' }
        if (boundary === 'owner') Object.assign(ui.admin, { id: 21, operation_scope: 'other' })
        if (boundary === 'role') Object.assign(ui.admin, { role: 'viewer', operation_scope: '' })
        if (boundary === 'CA') ui.admin.operation_scope = 'other-root'
        await act(async () => broadcast())
      }
      await resolve(boundary === 'ordinary' ? { serial_conflict: false, certificate_id: 'stale' } :
        boundary === 'wrong key' ? { key: 'other' } : {})
      assert.doesNotMatch(document.body.textContent, /Serial conflict/)
      assert.equal(find('a[href="/inventory?record=stale"]'), null)
      assert.equal(!!find('#issued-certificate-title'), result === 'completed' && ['ordinary', 'wrong key', 'session'].includes(boundary))
      assert.equal(ui.posts.length, 1)
    })
  }
}

for (const result of ['504 alias', 'unrecognized alias']) {
  for (const matches of [true, false]) {
    test('late signing GET preserves earlier original after ' + result + ', match=' + matches, async t => {
      const { ui, resolve, key } = await pendingSigningRead(t, '/issue', result, true)
      assert.ok(find('[aria-label="Signing status"] code').textContent === key)
      await resolve({ key: matches ? key : ui.lastHeaders['Idempotency-Key'] })
      assert.equal(document.body.textContent.includes('Serial conflict'), matches)
      assert.equal(ui.posts.length, 1)
      assert.equal(ui.statusReads, 2)
    })
  }
}

for (const matches of [true, false]) {
  test('late signing GET after Step UI 502 keeps serial unverified, match=' + matches, async t => {
    const { ui, resolve, key } = await pendingSigningRead(t, '/issue', 'Step UI 502')
    assert.match(document.body.textContent, /Unverified serial 9876543210/)
    await resolve({ key: matches ? key : 'different' })
    assert.equal(document.body.textContent.includes('Serial conflict'), matches)
    assert.doesNotMatch(document.body.textContent, /Signed certificate serial|Download Certificate|Installation Instructions|Start a new request/)
    assert.deepEqual(ui.successes, ['Independent notification'])
    assert.equal(ui.posts.length, 1)
    assert.equal(ui.statusReads, 1)
  })
}
