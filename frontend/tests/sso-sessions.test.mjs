import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import test from 'node:test'
import { compileFunction } from 'node:vm'
import { Window } from 'happy-dom'
import { act, createElement } from 'react'
import ts from 'typescript'

// React detects input event support at import time, once a DOM exists.
function createRoot(container) {
  return createRequire(import.meta.url)('react-dom/client').createRoot(container)
}

function load(file, mocks) {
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

test('SSO sign-out confirms the account, protects local users and refreshes after self sign-out', async t => {
  const window = new Window()
  let approve = false
  let prompt
  Object.assign(globalThis, { window, document: window.document, IS_REACT_ACT_ENVIRONMENT: true,
    confirm: text => { prompt = text; return approve } })
  const root = createRoot(document.body)
  t.after(async () => {
    await act(() => root.unmount())
    await window.happyDOM.close()
    for (const key of ['window', 'document', 'confirm', 'IS_REACT_ACT_ENVIRONMENT']) delete globalThis[key]
  })
  const users = [
    { id: 1, username: 'operator', auth_source: 'oidc', role: 'admin' },
    { id: 2, username: 'local', auth_source: 'local', role: 'admin' },
    { id: 3, username: 'reader', auth_source: 'oidc', role: 'none' },
  ]
  const calls = []
  const messages = []
  let refreshes = 0
  let fail = false
  const http = {
    interceptors: { request: { use() {} } },
    get: async () => ({ data: { users } }),
    post: async path => {
      calls.push(path)
      if (fail) throw new Error('private provider details')
    },
  }
  const { default: Users } = load('app/settings/user-management.tsx', {
    '@/lib/api': load('lib/api.ts', { axios: { default: { create: () => http } } }),
    '@/contexts/AuthContext': { useAuth: () => ({ admin: users[0], refresh: () => { refreshes++ } }) },
    '@/lib/utils': { formatDate: String },
    '@/components/Modal': { default: 'div' },
    'react-hot-toast': { toast: { success: text => messages.push(text), error: text => messages.push(text) } },
  })
  await act(async () => root.render(createElement(Users)))
  const buttons = document.querySelectorAll('button[aria-label^="End all Step UI sessions"]')
  assert.equal(buttons.length, 2)
  assert.match(buttons[1].getAttribute('aria-label'), /reader/)
  assert.match(document.body.textContent, /No access/)
  assert.equal(document.querySelectorAll('tbody select').length, 1)
  await act(async () => buttons[1].click())
  assert.match(prompt, /reader/)
  assert.deepEqual(calls, [])
  approve = true
  await act(async () => buttons[1].click())
  assert.deepEqual(calls, ['/api/users/3/revoke-sessions'])
  assert.match(messages.pop(), /Ended.*reader/)
  assert.equal(refreshes, 0)
  fail = true
  await act(async () => buttons[0].click())
  assert.equal(messages.pop(), 'Could not end SSO sessions')
  assert.equal(refreshes, 0)
  fail = false
  await act(async () => buttons[0].click())
  assert.match(prompt, /signs you out/)
  assert.equal(calls.at(-1), '/api/users/1/revoke-sessions')
  assert.equal(refreshes, 1)
})

function renderDOM(t) {
  const window = new Window({ url: 'http://127.0.0.1/login?sso_error=refresh_required' })
  Object.assign(globalThis, { window, document: window.document, location: window.location, IS_REACT_ACT_ENVIRONMENT: true })
  const root = createRoot(document.body)
  t.after(async () => {
    await act(() => root.unmount())
    await window.happyDOM.close()
    for (const key of ['window', 'document', 'location', 'IS_REACT_ACT_ENVIRONMENT']) delete globalThis[key]
  })
  return root
}

test('active SSO stays mounted, downgrade removes admin controls and a verification outage pauses the panel', async t => {
  const root = renderDOM(t)
  const clock = t.mock.method(Date, 'now', () => 1000)
  let calls = 0
  let success
  let failure
  let role = 'admin'
  const context = load('contexts/AuthContext.tsx', {
    '@/lib/auth': { authApi: { me: async () => {
      calls++
      return { authenticated: true, admin: { id: 8, role, auth_source: 'oidc' } }
    } } },
    '@/lib/api': { default: { interceptors: { response: {
      use(ok, fail) { success = ok; failure = fail },
      eject() {},
    } } } },
  })
  const { AuthGate } = load('components/auth/AuthGate.tsx', {
    '@/contexts/AuthContext': context,
    '@/components/ThemeToggle': { default: () => null },
    '@/lib/page-access': load('lib/page-access.ts', {}),
    './LoginScreen': { LoginScreen: () => 'Sign in' },
    'next/navigation': { usePathname: () => '/settings' }, 'next/link': {},
  })
  function Panel() {
    const { admin } = context.useAuth()
    return createElement('section', null, admin.role === 'admin' ? 'Administrator controls' : 'Read only')
  }
  await act(async () => root.render(createElement(context.AuthProvider, null, createElement(AuthGate, null, createElement(Panel)))))
  const original = document.querySelector('section')
  assert.match(original.textContent, /Administrator/)
  clock.mock.mockImplementation(() => 601_000)
  assert.equal(calls, 1)
  await act(async () => window.dispatchEvent(new window.Event('pointerdown')))
  await act(async () => window.dispatchEvent(new window.Event('keydown')))
  assert.equal(calls, 2)
  await act(async () => success({ headers: { 'x-step-ui-role': 'admin' } }))
  assert.equal(document.querySelector('section'), original)
  const respond = async (status, data, headers = {}) => {
    const error = { isAxiosError: true, response: { status, data, headers }, config: { url: '/api/users' } }
    await act(async () => { await failure(error).catch(() => {}) })
  }
  role = 'viewer'
  await respond(403, {}, { 'x-step-ui-role': 'viewer' })
  assert.equal(document.querySelector('section'), original)
  assert.equal(original.textContent, 'Read only')
  await respond(503, { code: 'sso_unavailable' })
  assert.match(document.body.textContent, /Access is paused/)
  assert.equal(document.querySelector('section'), null)
  assert.equal(calls, 2)
  await act(async () => document.querySelector('button').click())
  assert.equal(calls, 3)
  assert.equal(document.body.textContent, 'Read only')
  await respond(401, {})
  assert.equal(document.body.textContent, 'Sign in')
})

test('login explains missing refresh grant without starting another redirect', async t => {
  const root = renderDOM(t)
  const { LoginScreen } = load('components/auth/LoginScreen.tsx', {
    '@/components/Brand': { default: () => null },
    '@/components/ThemeToggle': { default: () => null },
    '@/contexts/AuthContext': { useAuth: () => ({}) },
    '@/lib/api': {
      accountsApi: { config: async () => ({ oidc_enabled: true }) },
      publicApiEndpoint: async path => path,
    },
  })
  const before = location.href
  await act(async () => root.render(createElement(LoginScreen)))
  assert.match(document.querySelector('[role=alert]').textContent, /refresh token grant.*scopes and consent/i)
  assert.equal(document.querySelector('a').getAttribute('href'), '/api/auth/oidc/login')
  assert.equal(location.href, before)
})

test('SSO settings show the interval and submit the selected value without returning credentials', async t => {
  const root = renderDOM(t)
  let payload
  const initial = {
    enabled: true, active: true, check_seconds: 300, provider_name: 'SSO', client_secret: 'set',
    issuer_url: 'https://id.example.test', redirect_url: 'https://ui.example.test/api/auth/oidc/callback',
    client_id: 'ui', groups_claim: 'groups', username_claim: 'preferred_username', scopes: 'openid profile email',
    admin_group: 'ops', viewer_group: 'read', trust_ca_root: false, extra_ca_pem: '',
  }
  const { default: Card } = load('app/settings/sso-settings.tsx', {
    '@/lib/api': { publicApiEndpoint: async () => initial.redirect_url, ssoSettingsApi: {
      get: async () => initial, save: async data => { payload = data; return { ...data, client_secret: 'set' } },
    } },
    '@/lib/navigation-guard': { useRegisterNavigationGuard() {} },
    '@/lib/copy-to-clipboard': {},
    'react-hot-toast': { toast: { success() {} } },
  })
  await act(async () => root.render(createElement(Card)))
  const input = document.getElementById('sso-check')
  const save = [...document.querySelectorAll('button')].find(button => button.textContent === 'Save')
  assert.equal(input.value, '300')
  assert.match(document.body.textContent, /refresh token grant/)
  const setSeconds = async value => act(async () => {
    Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(input, value)
    input.dispatchEvent(new window.Event('input', { bubbles: true }))
  })
  await setSeconds('301')
  assert.equal(save.disabled, true)
  await setSeconds('30')
  assert.equal(save.disabled, false)
  await act(async () => save.click())
  assert.equal(payload.check_seconds, 30)
  assert.equal(payload.client_secret, '')
})

test('pending TLS status cannot generate background traffic for an idle SSO tab', async t => {
  const root = renderDOM(t)
  const timer = t.mock.method(window, 'setInterval', () => 1)
  const clock = t.mock.method(Date, 'now', () => 0)
  let calls = 0
  let source = 'oidc'
  const { default: Status } = load('app/settings/ui-tls.tsx', {
    '@/contexts/AuthContext': { useAuth: () => ({ admin: { auth_source: source } }) },
    '@/lib/api': { certificateApi: { getCASettings: async () => { calls++; return {} } } },
  })
  const render = () => act(async () => root.render(createElement(Status, {
    initial: { days: 0, pending: true, host: 'local.test', not_after: '2030-01-01' }, canEdit: false,
  })))
  await render()
  clock.mock.mockImplementation(() => 600_000)
  assert.equal(timer.mock.callCount(), 0)
  assert.equal(calls, 0)
  await act(async () => window.dispatchEvent(new window.Event('keydown')))
  assert.equal(calls, 1)
  source = 'local'
  await render()
  assert.equal(timer.mock.callCount(), 1)
})

test('administrators see SSO transitions, targets, reasons and zero or multiple ended sessions', async t => {
  const root = renderDOM(t)
  const events = [
    { action: 'oidc.verification_unavailable', result: 'failure', who: 'system' },
    { action: 'oidc.verification_recovered', result: 'success', who: 'system' },
    { action: 'oidc.sessions_revoked', result: 'success', who: 'operator', target_username: 'reader', target_user_id: 7, sessions_ended: 2 },
    { action: 'oidc.role_changed', result: 'success', who: 'system', target_username: 'other', target_user_id: 9, sessions_ended: 0, reason: 'One session continued as viewer.' },
  ].map((event, id) => ({ ...event, id, timestamp: '2026-01-01T10:00:00Z', details: 'private IdP error' }))
  const loaded = Promise.withResolvers()
  const { default: Audit } = load('app/audit/page.tsx', {
    '@/app/navigation': { PageTitle: 'h1' },
    '@/lib/api': { default: { get: async () => {
      loaded.resolve()
      return { data: { events, has_more: false } }
    } } },
  })
  await act(async () => root.render(createElement(Audit)))
  await act(async () => loaded.promise)
  const text = document.body.textContent
  for (const label of ['SSO verification unavailable', 'SSO verification restored', 'operator', 'reader #7', '2 sessions ended', '0 sessions ended', 'One session continued as viewer.']) {
    assert.ok(text.includes(label), label)
  }
  assert.doesNotMatch(text, /private IdP error/)
})

test('open OIDC settings show a lost automatic signature even when CA is back', async t => {
  const root = renderDOM(t)
  const timer = t.mock.method(window, 'setInterval', () => 1)
  let calls = 0
  const { default: Status } = load('app/settings/ui-tls.tsx', {
    '@/contexts/AuthContext': { useAuth: () => ({ admin: { auth_source: 'oidc' } }) },
    '@/lib/api': { certificateApi: { getCASettings: async () => { calls++; return {} } } },
  })
  const render = (available, update) => act(async () => root.render(createElement(Status, {
    initial: { days: 0, pending: false, host: 'local.test', not_after: '2030-01-01', can_edit: true, ...update },
    canEdit: true, available,
  })))
  await render(true, {})
  assert.match(document.body.textContent, /Automatic renewal is enabled/)
  await render(false, {})
  await render(true, { stopped: true, error: 'Automatic issuance is stopped.' })
  assert.match(document.body.textContent, /Automatic issuance is stopped/)
  assert.doesNotMatch(document.body.textContent, /Automatic renewal is enabled|Save HTTPS validity/)
  assert.equal(timer.mock.callCount(), 0)
  assert.equal(calls, 0)
})

test('open TLS settings distinguish a successful default renewal from a later failure', async t => {
  const root = renderDOM(t)
  const { default: Status } = load('app/settings/ui-tls.tsx', {
    '@/contexts/AuthContext': { useAuth: () => ({ admin: { auth_source: 'oidc' } }) },
    '@/lib/api': { certificateApi: { getCASettings: () => assert.fail('idle session refresh') } },
  })
  const render = update => act(async () => root.render(createElement(Status, {
    initial: { days: 12, host: 'local.test', not_after: '2030-01-01', can_edit: true, ...update },
    canEdit: true, available: true,
  })))
  await render({ pending: true })
  await render({ pending: false, used_default: true, error: '', not_after: '2030-01-02' })
  assert.match(document.body.textContent, /renewed with the CA default validity/)
  assert.doesNotMatch(document.body.textContent, /Renewal failed/)
  assert.equal(document.querySelector('#ui-tls time').getAttribute('datetime'), '2030-01-02')
  await render({ pending: false, used_default: false, error: 'Renewal failed.' })
  assert.match(document.body.textContent, /Renewal failed/)
  assert.doesNotMatch(document.body.textContent, /renewed with the CA default validity/)
})
