import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import test from 'node:test'
import { GET } from '../src/app/config/route.ts'
import api from '../src/lib/api.ts'

const retired = [
  'API_AUTH_TOKEN', 'API_AUTH_TOKEN_FILE',
  'NEXT_PUBLIC_API_AUTH_TOKEN', 'NEXT_PUBLIC_API_AUTH_TOKEN_FILE',
]

test('config returns only the public API URL and rejects retired settings', async t => {
  const original = { ...process.env }
  t.after(() => { process.env = original })
  for (const key of retired) process.env[key] = ''
  Object.assign(process.env, {
    API_URL: '', NEXT_PUBLIC_API_URL: '', PROVISIONER_PASSWORD: 'private',
    INITIAL_ADMIN_PASSWORD: 'private', OIDC_CLIENT_SECRET: 'private',
  })
  for (const [mode, url, legacy, expected] of [
    ['development', '', '', 'http://localhost:8080'],
    ['production', '', '', '/'],
    ['production', '', 'https://api.example.test', 'https://api.example.test'],
    ['production', '/', 'https://api.example.test', '/'],
    ['production', 'http://localhost:8181', '', 'http://localhost:8181'],
  ]) {
    Object.assign(process.env, { NODE_ENV: mode, API_URL: url, NEXT_PUBLIC_API_URL: legacy })
    const response = await GET()
    assert.equal(response.status, 200)
    assert.equal(response.headers.get('Cache-Control'), 'private, no-store')
    assert.deepEqual(await response.json(), { apiUrl: expected })
  }

  const log = t.mock.method(console, 'error', () => {})
  for (const key of retired) {
    process.env[key] = '/private/test-value'
    const response = await GET()
    assert.equal(response.status, 500)
    assert.deepEqual(await response.json(), { error: 'API configuration unavailable' })
    const [message] = log.mock.calls.at(-1).arguments
    assert.ok(message.includes(key) && message.includes('docs/migration.md#api-auth-token'))
    assert.doesNotMatch(JSON.stringify(log.mock.calls.at(-1).arguments), /private/)
    process.env[key] = ''
  }
})

test('the build rejects a legacy public token without logging its value', () => {
  const result = spawnSync(process.execPath, ['next.config.js'], {
    cwd: new URL('../', import.meta.url), encoding: 'utf8',
    env: { NEXT_PUBLIC_API_AUTH_TOKEN: 'private-test-value' },
  })
  assert.equal(result.status, 1)
  assert.match(result.stderr, /NEXT_PUBLIC_API_AUTH_TOKEN is no longer supported/)
  assert.doesNotMatch(result.stdout + result.stderr, /private-test-value/)
})

test('the browser retries failed config and ignores tickets from older frontends', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ apiUrl: '/', browserTicket: 'obsolete', expiresAt: 1 }))
  fetch.mock.mockImplementationOnce(async () => new Response(null, { status: 500 }))
  const request = () => api.get('/api/auth/me', { adapter: async config => ({ config }) })
  await assert.rejects(request(), /Cannot read API configuration/)
  for (const { config } of await Promise.all([request(), request()])) {
    assert.equal(config.baseURL, '/')
    assert.equal(config.withCredentials, true)
    assert.equal(config.headers.has('Authorization'), false)
  }
  assert.equal(fetch.mock.callCount(), 2)
})
