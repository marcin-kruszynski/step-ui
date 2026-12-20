import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import test from 'node:test'
import { compileFunction } from 'node:vm'
import { Window } from 'happy-dom'
import { act, createElement } from 'react'
import { createRoot } from 'react-dom/client'
import ts from 'typescript'

// Exercise the page and its API client without starting Next or contacting a server.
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

function setup(t, api) {
  const window = new Window()
  Object.assign(globalThis, { window, document: window.document, IS_REACT_ACT_ENVIRONMENT: true })
  const root = createRoot(document.body)
  t.after(async () => {
    await act(() => root.unmount())
    await window.happyDOM.close()
    delete globalThis.window
    delete globalThis.document
    delete globalThis.IS_REACT_ACT_ENVIRONMENT
  })
  let admin
  const notices = new Map()
  const show = (message, { id }) => notices.set(id, message)
  const { default: Alerts } = load('app/alerts/page.tsx', {
    '@/contexts/AuthContext': { useAuth: () => ({ admin }) },
    '@/app/navigation': { PageTitle: 'h1' },
    '@/lib/navigation-guard': { useRegisterNavigationGuard() {} },
    '@/lib/utils': { formatDate: String },
    '@/lib/alerts-api': load('lib/alerts-api.ts', { './api': { default: api } }),
    'react-hot-toast': { toast: { success: show, error: show, remove: id => notices.delete(id) } },
  })
  return {
    notices,
    render: async user => {
      admin = user
      await act(async () => root.render(createElement(Alerts)))
    },
  }
}

const viewer = { id: 1, role: 'viewer' }
const admin = { id: 1, role: 'admin' }
const summary = { enabled: true, check_interval_minutes: 60, last_check: null }
const details = {
  ...summary, last_result: 'private delivery error', ca_root_error: 'private CA',
  destinations: [{ id: 'mail', last_error: 'private recipient' }], recent: [], upcoming: [],
}

test('viewers request only status and never render extra fields or raw errors', async t => {
  const calls = []
  const { render, notices } = setup(t, {
    async get(path) {
      calls.push(path)
      if (calls.length > 1) throw { response: { data: { error: 'private error' } } }
      return { data: details }
    },
  })
  await render(null)
  assert.deepEqual(calls, [])
  await render(viewer)
  assert.deepEqual(calls, ['/api/alerts/status'])
  assert.match(document.body.textContent, /Alerts are on.*60 minutes.*Last check: never/)
  assert.doesNotMatch(document.body.innerHTML, /private|Delivery|destination|threshold|SMTP|MQTT/i)
  assert.equal(document.querySelector('input, button, select, [role=alert]'), null)

  await render({ ...viewer, id: 2 })
  assert.match(document.querySelector('[role=alert]').textContent, /Retry/)
  assert.doesNotMatch(document.body.innerHTML, /private|Alerts are on/)
  assert.equal(notices.size, 0)
})

test('switching from admin to viewer clears settings, notifications and pending results', async t => {
  const calls = []
  const pending = Promise.withResolvers()
  const responses = {
    '/api/alerts/schema': { types: [{ type: 'email', label: 'SMTP', fields: [] }] },
    '/api/alerts/config': {
      enabled: true, trust_ca_root: true, thresholds: [7],
      destinations: [{ id: 'mail', name: 'private mail', type: 'email', enabled: true, settings: {}, secrets: {} }],
    },
    '/api/alerts/status': details,
  }
  const { render, notices } = setup(t, {
    async get(path) {
      calls.push(path)
      return { data: responses[path] }
    },
    async post(path) {
      calls.push(path)
      if (path.endsWith('/test')) return pending.promise
      return { data: { summary: 'private result' } }
    },
  })
  await render(admin)
  assert.equal(document.querySelector('[aria-label="Destination name"]').value, 'private mail')
  assert.match(document.body.textContent, /private recipient/)
  assert.match(document.body.textContent, /SMTP/)
  const click = label => act(async () => [...document.querySelectorAll('button')].find(b => b.textContent === label).click())
  await click('Check now')
  assert.deepEqual([...notices.values()], ['private result'])
  await click('Test')
  assert.equal(calls.at(-1), '/api/alerts/destinations/mail/test')

  calls.length = 0
  responses['/api/alerts/status'] = { ...summary, enabled: false }
  await render(viewer)
  await act(async () => pending.reject({ response: { data: { error: 'private late error' } } }))
  assert.deepEqual(calls, ['/api/alerts/status'])
  assert.match(document.body.textContent, /Alerts are off/)
  assert.doesNotMatch(document.body.innerHTML, /private|SMTP|Check now/)
  assert.equal(document.querySelector('input, button, select'), null)
  assert.equal(notices.size, 0)
})

test('late admin settings cannot replace the viewer summary or trigger more requests', async t => {
  const calls = []
  const pending = Promise.withResolvers()
  const { render, notices } = setup(t, {
    async get(path) {
      calls.push(path)
      if (path === '/api/alerts/config') return pending.promise
      if (path === '/api/alerts/schema') return { data: { types: [] } }
      return { data: summary }
    },
  })
  await render(admin)
  assert.ok(document.querySelector('[role=status]'))
  await render({ ...viewer, id: 2 })
  await act(async () => pending.resolve({ data: { step_ui_url: 'https://private.test' } }))
  assert.deepEqual(calls, ['/api/alerts/schema', '/api/alerts/config', '/api/alerts/status'])
  assert.match(document.body.textContent, /Alerts are on/)
  assert.equal(document.querySelector('input, button, select'), null)
  assert.equal(notices.size, 0)
})

test('SSO availability is a separate, explicit choice for each destination', async t => {
  const fields = [
    { key: 'notify_issued', kind: 'checkbox', label: 'Certificate issued' },
    { key: 'notify_sso', kind: 'checkbox', label: 'SSO verification outage and recovery' },
  ]
  const config = {
    enabled: true, trust_ca_root: false, thresholds: [7],
    destinations: ['one', 'two'].map(id => ({
      id, name: id, type: 'webhook', enabled: true, settings: { notify_issued: 'true' }, secrets: {},
    })),
  }
  let saved
  const { render } = setup(t, {
    async get(path) {
      if (path.endsWith('/schema')) return { data: { types: [{ type: 'webhook', label: 'Webhook', fields }] } }
      return { data: path.endsWith('/config') ? config : details }
    },
    async put(path, body) {
      assert.equal(path, '/api/alerts/config')
      saved = body
      return { data: body }
    },
  })
  await render(admin)
  const controls = [...document.querySelectorAll('fieldset')].filter(el => el.querySelector('legend').textContent === 'Service availability')
  assert.equal(controls.length, 2)
  const inputs = controls.map(el => el.querySelector('input'))
  assert.deepEqual(inputs.map(i => i.checked), [false, false])
  await act(async () => inputs[1].click())
  await act(async () => [...document.querySelectorAll('button')].find(el => el.textContent === 'Save changes').click())
  assert.deepEqual(saved.destinations.map(d => d.settings), [{ notify_issued: 'true' }, { notify_issued: 'true', notify_sso: 'true' }])
  await render(viewer)
  assert.doesNotMatch(document.body.textContent, /SSO verification outage/)
})
