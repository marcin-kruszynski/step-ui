import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import test from 'node:test'
import api, { publicApiEndpoint } from '../src/lib/api.ts'

const retired = [
  'API_AUTH_TOKEN', 'API_AUTH_TOKEN_FILE',
  'NEXT_PUBLIC_API_AUTH_TOKEN', 'NEXT_PUBLIC_API_AUTH_TOKEN_FILE',
]

test('all retired settings fail closed without values', () => {
  for (const key of retired) {
    const result = spawnSync(process.execPath, ['next.config.js'], {
      cwd: new URL('../', import.meta.url), encoding: 'utf8',
      env: { [key]: 'private-test-value' },
    })
    assert.equal(result.status, 1)
    assert.ok(result.stderr.includes(key) && result.stderr.includes('docs/migration.md#api-auth-token'))
    assert.doesNotMatch(result.stdout + result.stderr, /private-test-value/)
  }
})

test('login, callback and terminal stay local even without config', async t => {
  globalThis.window = { location: { origin: 'https://local.test' } }
  t.after(() => { delete globalThis.window })
  for (const path of ['/api/auth/oidc/login', '/api/auth/oidc/callback', 'api/terminal-download']) {
    assert.equal(await publicApiEndpoint(path), 'https://local.test/' + path.replace(/^\//, ''))
  }
  await assert.rejects(publicApiEndpoint('//foreign.test/api/'))
  const fetch = t.mock.method(globalThis, 'fetch', async () => { throw Error('unavailable') })
  const request = () => api.get('/api/auth/me', { adapter: async config => ({ config }) })
  for (const { config } of await Promise.all([request(), request()])) {
    assert.equal(config.baseURL, '/')
    assert.equal(config.withCredentials, true)
    assert.equal(config.headers.has('Authorization'), false)
  }
  assert.equal(fetch.mock.callCount(), 0)
})
