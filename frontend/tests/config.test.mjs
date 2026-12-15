import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { NextRequest } from 'next/server.js'
import { GET } from '../src/app/config/route.ts'

test('config signs tickets server-side and fails closed on bad token files', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'step-ui-'))
  const path = join(dir, 'private-token')
  const original = { ...process.env }
  t.after(async () => {
    process.env = original
    await rm(dir, { recursive: true })
  })
  const origin = 'https://ui.example.test'
  Object.assign(process.env, {
    STEP_UI_ORIGIN: origin, STEP_UI_PUBLISHED_HTTPS: '', API_URL: '/',
    API_AUTH_TOKEN: '', API_AUTH_TOKEN_FILE: '', NEXT_PUBLIC_API_AUTH_TOKEN: '',
  })
  const request = new NextRequest(origin + '/config')
  assert.deepEqual(await (await GET(request)).json(), { apiUrl: '/' })

  async function checkTicket(key) {
    const body = await (await GET(request)).json()
    const signature = createHmac('sha256', key)
      .update('step-ui/browser/v1\n' + origin + '\n' + body.expiresAt).digest('hex')
    assert.deepEqual(body, {
      apiUrl: '/', expiresAt: body.expiresAt, browserTicket: 'ui1.' + body.expiresAt + '.' + signature,
    })
  }
  process.env.NEXT_PUBLIC_API_AUTH_TOKEN = 'legacy'
  await checkTicket('legacy')
  process.env.API_AUTH_TOKEN_FILE = path
  process.env.API_AUTH_TOKEN = 'direct'
  await checkTicket('direct')
  process.env.API_AUTH_TOKEN = ''
  const log = t.mock.method(console, 'error', () => {})
  for (const content of [undefined, '', '\r\n']) {
    if (content !== undefined) await writeFile(path, content)
    const response = await GET(request)
    assert.equal(response.status, 500)
    assert.deepEqual(await response.json(), { error: 'API configuration unavailable' })
    assert.deepEqual(log.mock.calls.at(-1).arguments, ['API_AUTH_TOKEN_FILE is unreadable or empty'])
  }
  await writeFile(path, ' file key \r\n\n')
  await checkTicket(' file key ')
})
