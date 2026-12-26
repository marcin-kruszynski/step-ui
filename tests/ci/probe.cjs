const { chromium } = require('playwright-core')
const { X509Certificate, randomUUID, createHash } = require('node:crypto')
const fs = require('node:fs')
const assert = require('node:assert/strict')
const [mode, version] = process.argv.slice(2)
const modern = version !== '3.2.0'
const unified = process.argv[4] === 'current'
const secure = !!process.env.NODE_EXTRA_CA_CERTS
const origin = secure ? "https://localhost:8443" : unified ? 'http://localhost:8080' : 'http://localhost:3000'
const api = secure || process.argv[4] === 'dev' ? origin + '/api' : 'http://localhost:8080/api'
const file = '/tmp/expected'
const hash = data => createHash('sha256').update(data).digest('hex')
let stage = 'launch'
let browser

async function run() {
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', args: ['--disable-dev-shm-usage'] })
  const admin = await browser.newContext()
  const viewer = await browser.newContext()
  const page = await admin.newPage()
  const seed = mode === 'seed'
  const state = seed ? { records: [], viewer: randomUUID() } : JSON.parse(fs.readFileSync(file))
  const password = fs.readFileSync('/login/admin', 'utf8').trim()
  let marker
  async function request(ctx, path, method = 'GET', data, status, headers = {}) {
    stage = method + ' ' + path.split('/')[1]
    const res = await ctx.request.fetch(api + path, { method, data, headers: { Origin: origin, ...headers } })
    if (status ? res.status() !== status : !res.ok()) throw Error('HTTP ' + res.status())
    return res
  }
  async function get(path, ctx = admin) {
    return (await request(ctx, path)).json()
  }
  async function login(p, name, pass, role, route = '') {
    stage = 'login ' + role
    await p.goto(origin + route)
    await p.fill('#username', name)
    await p.fill('#password', pass)
    const result = p.waitForResponse(r => r.url() === api + '/auth/login' && r.request().method() === 'POST')
    await p.click('button[type=submit]')
    assert.equal((await result).status(), 200)
    await p.locator('#username').waitFor({ state: 'hidden' })
    const me = await get('/auth/me', p.context())
    assert.equal(me.role, role)
    assert.equal(me.username, name)
    return me.operation_session
  }
  stage = 'public root'
  const roots = await viewer.request.get(origin + '/roots.pem')
  assert(roots.ok())
  const root = hash(new X509Certificate(await roots.body()).raw)
  assert.equal(hash(await (await viewer.request.get(origin + '/root.cer')).body()), root)
  if (seed) state.root = root
  assert.equal(root, state.root)
  await request(viewer, '/certs', 'GET', undefined, 401)
  if(mode==='logout'||mode==='invalidate'){
    const prior=await browser.newContext({storageState:'/tmp/prior'})
    if(mode==='logout') await request(prior,'/auth/logout','POST',{},200)
    else {
      const user=(await get('/users',prior)).users.find(u=>u.username==='labreader')
      await request(prior,'/users/'+user.id+'/revoke-sessions','POST',{},204)
    }
    await browser.close()
    return
  }
  marker = await login(page, 'operator', password, 'admin')
  if(seed && process.argv[5]==='oidc') await admin.storageState({path:'/tmp/prior'})
  if (seed) {
    await request(admin, '/users', 'POST', { username: 'reader', password: state.viewer, role: 'viewer' })
    await request(admin, '/alerts/config', 'PUT', {
      enabled: false, thresholds: [7], time_zone: 'UTC',
      destinations: [{ name: 'fixture', type: 'webhook', enabled: false, settings: { format: 'json' },
        secrets: { url: 'http://127.0.0.1:9901/sink/' + randomUUID() } }]
    })
  }
  const settings = await get('/alerts/config')
  assert.equal(settings.enabled, false)
  assert.equal(settings.destinations[0].enabled, false)
  assert.equal(settings.destinations[0].secrets.url, 'set')
  if (process.argv[5] === 'oidc') {
    stage = 'OIDC callback'
    const sso = await browser.newContext()
    const tab = await sso.newPage()
    await tab.goto(api + '/auth/oidc/login')
    assert.equal(new URL(tab.url()).origin, origin)
    const who = await get('/auth/me', sso)
    assert.equal(who.auth_source, 'oidc')
    assert.equal(who.role, 'viewer')
    await request(sso, '/audit', 'GET', undefined, 403)
    await sso.close()
    console.log('PASS OIDC callback and Viewer')
  }
  const vp = await viewer.newPage()
  await login(vp, 'reader', state.viewer, 'viewer')
  assert.equal((await get('/auth/me')).role, 'admin')
  const input = cn => ({ cn, sans: [cn], not_after_days: 2, key_type: 'ec-p384', format: 'pem', retain_certificate: true })
  await request(viewer, '/certs/issue', 'POST', input('denied.example.test'), 403)
  await request(viewer, '/audit', 'GET', undefined, 403)
  if (modern) {
    await request(viewer, '/operations/fixture/reconcile', 'POST', {}, 403)
    const role = await request(viewer, '/operations', 'GET', undefined, 403)
    assert.deepEqual(await role.json(), { error: 'Administrator access required' })
    const session = await request(admin, '/operations', 'GET', undefined, 403)
    assert.equal((await session.body()).length, 0)
  }
  const headers = key => modern ? { 'Idempotency-Key': key, 'X-Step-Session': marker } : {}
  if (seed || mode === 'extend') {
    for (const archived of [false, true]) {
      const cn = (archived ? 'old' : 'active') + version.replaceAll('.', '') + '.example.test'
      const key = 'ui.' + randomUUID()
      const issued = await (await request(admin, '/certs/issue', 'POST', input(cn), undefined, headers(key))).json()
      assert(issued.download.data.length)
      const { id, serial, version: revision } = issued.certificate
      assert(id && serial)
      const path = '/certs/' + id
      if (modern) await request(admin, path + '/metadata', 'PUT', { version: revision ?? 0, service: cn, inventory_owner: 'Lab' })
      if (archived) {
        await request(admin, path + '/revoke', 'POST', {}, undefined, headers('ui.' + randomUUID()))
        await request(admin, path + '/archive', 'POST', {})
      }
      state.records.push({ id, cn, serial, archived, modern, key })
    }
  }
  const active = (await get('/certs', viewer)).certificates
  const archive = (await get('/certs/archived', viewer)).certificates
  assert.equal(active.length + archive.length, state.records.length)
  const events = (await get('/audit?limit=100')).events
  const ops = modern ? (await (await request(admin, '/operations', 'GET', undefined, undefined,
    { 'X-Step-Session': marker })).json()).operations : []
  for (const rec of state.records) {
    stage = 'inventory'
    const row = (rec.archived ? archive : active).find(r => r.id === rec.id)
    assert.equal(row.serial, rec.serial)
    assert.equal(row.cn, rec.cn)
    assert.equal(row.status, rec.archived ? 'revoked' : 'active')
    const actions = ['issued']
    if (rec.modern) actions.push('metadata_updated')
    if (rec.archived) actions.push('revoked', 'archived')
    rec.audit ??= {}
    for (const action of actions) {
      stage = 'audit ' + action
      const matches = events.filter(e => e.cert_id === rec.id && e.who === 'operator' &&
        e.result === 'success' && e.action === action)
      assert.equal(matches.length, 1)
      assert(matches[0].id)
      rec.audit[action] ??= matches[0]
      assert.deepEqual(matches[0], rec.audit[action])
    }
    const path = '/certs/' + rec.id
    const leaf = await (await request(admin, path + '/download')).body()
    const chain = await (await request(admin, path + '/chain')).body()
    stage = 'certificate association'
    const cert = new X509Certificate(leaf)
    assert.equal(BigInt('0x' + cert.serialNumber).toString(), rec.serial)
    assert(cert.checkHost(rec.cn))
    const intermediate = new X509Certificate(chain)
    assert(cert.verify(intermediate.publicKey))
    assert(intermediate.verify(new X509Certificate(await roots.body()).publicKey))
    rec.files ??= [hash(leaf), hash(chain)]
    assert.deepEqual([hash(leaf), hash(chain)], rec.files)
    if (rec.modern) {
      stage = 'operation result'
      const detail = (await get(path)).certificate
      assert.equal(detail.service, rec.cn)
      assert.equal(detail.inventory_owner, 'Lab')
      const op = ops.find(o => o.key === rec.key)
      assert(op.id && op.id !== rec.serial)
      assert(!op.serial_conflict && !row.serial_conflict)
      assert.equal(op.kind, 'issue')
      assert.equal(op.authority, root)
      stage = 'verified proof'
      assert.equal(op.evidence, 'verified_leaf')
      assert.equal(op.leaf_sha256, hash(cert.raw))
      assert.equal(op.issuer_sha256, hash(intermediate.raw))
      rec.leaf = hash(cert.raw)
      rec.case ??= op.id
      assert.deepEqual([op.id, op.state, op.certificate_id, op.serial], [rec.case, 'completed', rec.id, rec.serial])
    }
  }
  const selected = active[0]
  if (seed && modern) {
    const fresh = await browser.newContext()
    const direct = await fresh.newPage()
    const origins = new Set()
    direct.on('request', r => origins.add(new URL(r.url()).origin))
    await login(direct, 'reader', state.viewer, 'viewer', '/inventory?record=' + selected.id)
    await direct.locator('#certificate-title').locator('..').locator('..').filter({ hasText: selected.cn }).waitFor()
    assert((await fresh.request.get(origin + '/roots.pem')).ok())
    if (unified) assert.deepEqual([...origins], [origin])
    console.log('PASS direct login record root origins', origins.size)
  }
  stage = 'viewer inventory'
  await vp.goto(origin + '/inventory')
  await vp.locator('tr').filter({ hasText: selected.cn }).first().waitFor()
  stage = 'issue form'
  await page.goto(origin + '/issue')
  await page.locator('[name=cn]').first().fill('form.example.test')
  stage = 'record refresh'
  await page.goto(origin + '/inventory' + (modern ? '?record=' + selected.id : ''))
  for (let i = 0; i < 2; i++) {
    if (i) await page.reload()
    if (!modern) await page.locator('tr').filter({ hasText: selected.cn }).locator('[title="View Details"]').click()
    await page.locator('#certificate-title').waitFor()
    await page.locator('#certificate-title').locator('..').locator('..').filter({ hasText: selected.cn }).waitFor()
  }
  if (modern) {
    stage = 'operations page'
    await page.goto(origin + '/inventory/operations')
    for (const rec of state.records.filter(r => r.modern)) {
      const item = page.locator('details').filter({ hasText: rec.case })
      await item.locator('summary').filter({ hasText: 'Issue · Recorded' }).click()
      await item.locator('summary').getByText(rec.serial, { exact: true }).waitFor()
      for (const text of [rec.case, rec.id, rec.leaf, root, 'CA chain and request key verified']) {
        await item.getByText(text, { exact: true }).waitFor()
      }
    }
  }
  if (unified && selected && state.records.find(r => r.id === selected.id)?.modern) {
    stage = 'operation refresh'
    const rec = state.records.find(r => r.id === selected.id)
    await page.reload()
    const item = page.locator('details').filter({ hasText: rec.case })
    await item.locator('summary').getByText(rec.serial, {exact:true}).waitFor()
    if (!await item.evaluate(el => el.open)) await item.locator('summary').click()
    for (const value of [rec.case, rec.id, rec.leaf]) await item.getByText(value,{exact:true}).waitFor()
    console.log('PASS refreshed operation case, serial, record, leaf')
  }
  fs.writeFileSync(file, JSON.stringify(state), { mode: 0o600 })
  console.log('PASS', version, mode, state.records.length)
}
run().catch(e => {
  console.error('FAIL', stage, /^HTTP \d+$/.test(e.message) ? e.message : e.name,
    e.stack.match(/probe.cjs:\d+/)?.[0] ?? '')
  process.exitCode = 1
}).finally(() => browser?.close())
