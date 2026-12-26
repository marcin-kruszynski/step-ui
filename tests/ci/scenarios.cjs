const { chromium } = require('playwright-core')
const fs = require('node:fs')
const assert = require('node:assert/strict')
const [mode, tree, expectedVersion] = process.argv.slice(2)
const current = mode === 'browser'
const origin = current ? 'http://localhost:8080' : 'http://localhost:3000'
const password = fs.readFileSync('/login/admin','utf8').trim()
const state = JSON.parse(fs.readFileSync('/tmp/expected'))
const rec = state.records.find(r => !r.archived)
let browser, stage = 'start'
const widths = [1280,320]
async function run() {
  browser = await chromium.launch({executablePath:'/usr/bin/chromium', args:['--disable-dev-shm-usage']})
  const ctx = await browser.newContext()
  ctx.setDefaultTimeout(15000)
  const p = await ctx.newPage()
  const resize = width => p.setViewportSize({width,height:800})
  async function shot(name,width) {
    await resize(width)
    await p.evaluate(() => document.fonts.ready)
    const overflow = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth)
    console.log('VIEW',name,width,'overflow',overflow)
    if (current) assert(overflow <= 1)
    // Hide the text in its own stacking context. A Playwright overlay would
    // cover the sticky build warning when the page scrolls over the number.
    await p.screenshot({
      path:'/tmp/'+name+width+'.png',
      mask:[p.locator('input[type=password]')],
      style:'[aria-label="Signing status"] code { visibility: hidden !important }',
    })
  }
  stage='login'
  if (current) {
    for (const [path,code] of [['/readyz',200],['/health',200],['/api/version',401],['/api/terminal-download',404],['/api/system-info',404],['/system-info',404],['/api/no',404],['/missing',404],['/_next/static/old.js',404]]) {
      const r=await ctx.request.get(origin+path)
      assert.equal(r.status(),code)
      assert.equal(r.headers()['cache-control'],'no-store')
    }
    for(const [path,type] of [['/inventory/','text/html'],['/inventory.txt?_rsc=x','text/plain']]){
      const head=await ctx.request.head(origin+path)
      assert.equal(head.status(),200)
      assert(head.headers()['content-type'].startsWith(type))
      assert.equal(head.headers()['cache-control'],'no-cache')
      assert.equal((await head.body()).length,0)
    }
    assert.equal((await ctx.request.post(origin+'/issue')).status(),405)
    await p.goto(origin)
    for(const alias of ['/index','/index.html','/issue.html?renew=x','/sign-csr.html','/%69ssue','/issue%2F','/issue//','/inventory%2Foperations']){
      // A top-level navigation to an empty 404 can trigger Chromium's own error page.
      const result=await p.evaluate(async path=>{
        const response=await fetch(path,{redirect:'error'})
        return [response.status,(await response.arrayBuffer()).byteLength]
      },alias)
      assert.deepEqual(result,[404,0])
    }
    console.log('PASS HTML and encoded aliases rejected')
    const config=await ctx.request.get(origin+'/config')
    assert.deepEqual(await config.json(),{apiUrl:'/'})
    assert.equal(config.headers()['cache-control'],'no-store')
    for(const [file,type] of [['roots.pem','application/x-pem-file'],['root.cer','application/x-x509-ca-cert']]){
      const r=await ctx.request.get(origin+'/'+file)
      assert.equal(r.headers()['content-disposition'],'attachment; filename="'+file+'"')
      assert.equal(r.headers()['content-type'],type)
      assert.equal(r.headers()['cache-control'],'no-store')
    }
    await p.goto(origin+'/login?sso_error=constructor&next=https://foreign.invalid')
    await p.getByText('Single sign-on failed. Please try again.').waitFor()
    assert.equal(p.url(),origin+'/?sso_error=constructor')
    await p.route(origin+'/config',r=>r.abort())
  }
  await p.goto(origin+'/login?sso_error=state_expired')
  await p.getByText(/That sign-in attempt expired/).waitFor()
  for (const w of widths) await shot('login',w)
  await p.fill('#username','operator')
  await p.keyboard.press('Tab')
  assert(await p.locator('#password').evaluate(n=>n===document.activeElement))
  await p.keyboard.type(password)
  await p.keyboard.press('Enter')
  await p.locator('#username').waitFor({state:'hidden'})
  if (mode==='dev') {
    await p.goto(origin+'/inventory?record='+rec.id)
    await p.locator('#certificate-title').waitFor()
    console.log('PASS next dev login and inventory')
    return
  }
  stage='renew'
  await p.goto(origin+'/issue?renew='+rec.id)
  for(const w of widths){
    await resize(w)
    await p.reload()
    await p.getByRole('heading',{name:rec.cn,exact:true}).waitFor()
    assert.equal(await p.locator('[name=cn]').first().inputValue(),rec.cn)
    await shot('renew',w)
  }
  stage='pages'
  for(const [path,text] of [['archive','Certificate archive'],['audit','Audit Log'],['alerts','Certificate Alerts'],['settings','System information']]){
    stage=path
    await p.goto(origin+'/'+path)
    await p.getByRole('heading',{name:text,exact:true}).first().waitFor()
  }
  if(!current)return
  const version=async()=> (await ctx.request.get(origin+'/api/version')).json()
  const a=await version()
  assert.equal(a.commit,'tree:'+tree+'-A')
  assert.equal(a.version, expectedVersion)
  await p.locator('footer').filter({hasText:expectedVersion}).waitFor()
  await p.locator('#system').getByText(a.commit,{exact:true}).waitFor()
  await p.locator('footer').filter({hasText:tree+'-A'}).waitFor()
  console.log('PASS login keyboard, refreshed renewal, archive audit alerts settings version')
  stage='csr'
  await p.goto(origin+'/sign-csr')
  await p.fill('#csr_pem',fs.readFileSync('/tmp/request','utf8'))
  await p.click('button[type=submit]')
  async function download(name) {
    const [file]=await Promise.all([p.waitForEvent('download'),p.getByRole('button',{name,exact:true}).click()])
    assert(fs.statSync(await file.path()).size>0)
    await file.delete()
  }
  await download('Download Certificate')
  await download('Download Chain')
  console.log('PASS CSR and two downloads')
  stage='loss'
  let writes=0, reads=0
  p.on('request',r=>{
    if(r.method()==='POST' && r.url().includes('/api/certs/'))writes++
    if(r.url().includes('/api/operations/status'))reads++
  })
  await p.goto(origin+'/issue')
  const submit=async cn=>{
    await p.locator('[name=cn]').first().fill(cn)
    await p.click('button[type=submit]')
  }
  await p.route('**/api/certs/issue',async r=>{
    assert((await r.fetch()).ok())
    await r.abort()
  },{times:1})
  await submit('lost.example.test')
  await p.getByText('Unable to confirm issuance').waitFor()
  const check=()=>p.getByRole('region',{name:'Signing status'}).getByRole('button',{name:'Check status'}).click()
  await check()
  await p.getByText(/Issuance confirmed/).waitFor()
  assert.equal(writes,1)
  assert(reads>0)
  console.log('PASS lost reply writes',writes,'status reads',reads)
  stage='router'
  await p.goto(origin+'/inventory')
  const renew=p.locator('[id="inventory-renew-'+rec.id+'"]')
  await renew.waitFor()
  await p.evaluate(()=>{window.inventoryDocument=true})
  await renew.click()
  await p.waitForURL(origin+'/issue?renew='+rec.id)
  await p.getByRole('heading',{name:rec.cn,exact:true}).waitFor()
  assert(await p.evaluate(()=>window.inventoryDocument))
  console.log('PASS Next Inventory to renewal, same document')
  stage='replacement'
  await p.getByRole('button',{name:'Reissue with a new key'}).click()
  const bundle='Download Certificate Bundle'
  const button=p.getByRole('button',{name:bundle})
  await button.waitFor()
  assert(await p.locator('[aria-labelledby=issued-certificate-title]').evaluate(n=>n===document.activeElement))
  stage='session'
  async function change(username,password){
    const res=await ctx.request.post(origin+'/api/auth/login',{data:{username,password},headers:{Origin:origin}})
    assert(res.ok())
    const me=p.waitForResponse(r=>r.url().endsWith('/api/auth/me'))
    await p.evaluate(()=>new BroadcastChannel('step-ui-session').postMessage('changed'))
    await me
  }
  const renewed=p.waitForResponse(r=>r.url().endsWith('/api/operations/status') && r.status()===200)
  await change('operator',password)
  await renewed
  await button.waitFor()
  stage='conflict'
  await p.route('**/api/operations/status',async route=>{
    const response=await route.fetch()
    const json=await response.json()
    json.operation.serial_conflict=true
    await route.fulfill({response,json})
  })
  await check()
  await p.getByText(/Serial conflict. Save the bundle/).waitFor()
  assert.equal(await p.getByText(/Install and test|installation instructions/).count(),0)
  await p.locator('#issued-certificate-title').evaluate(n=>n.scrollIntoView({block:'center'}))
  await shot('conflict',320)
  stage='swap'
  const scripts=await p.locator('script[src]').evaluateAll(nodes=>nodes.map(n=>n.src))
  const before=p.url()
  let navigations=0
  p.on('framenavigated',()=>navigations++)
  fs.writeFileSync('/tmp/swap','')
  for(let i=0;i<600&&!fs.existsSync('/tmp/swapped');i++)await new Promise(r=>setTimeout(r,200))
  assert.equal((await version()).commit,'tree:'+tree)
  stage='cancel'
  const prompts=[]
  let agree=false
  p.on('dialog',async dialog=>{
    prompts.push(dialog.type())
    if(agree) await dialog.accept()
    else await dialog.dismiss()
  })
  const cancel=p.getByRole('link',{name:'Cancel',exact:true})
  await cancel.click()
  assert.deepEqual(prompts,['confirm'])
  assert.equal(p.url(),before)
  await button.waitFor()
  stage='back'
  const previousInventory=await p.evaluate(()=>{
    const entry=navigation.entries()[navigation.currentEntry.index-1]
    return !!entry && new URL(entry.url).pathname==='/inventory'
  })
  assert(previousInventory)
  // A cancelled traversal may reject goBack without committing a document.
  const back=p.goBack({waitUntil:'commit',timeout:3000}).catch(()=>null)
  const dialog=p.getByRole('dialog',{name:'Leave this page?'})
  await dialog.getByText(/Save the bundle/).waitFor()
  await p.waitForFunction(url=>location.href===url, before)
  await back
  await shot('back',320)
  await dialog.getByRole('button',{name:'Stay on page'}).click()
  assert.deepEqual(prompts,['confirm'])
  await button.waitFor()
  assert(await p.evaluate(()=>window.inventoryDocument))
  assert.equal(writes,2)
  console.log('PASS cancelled link and Back, result retained, writes',writes)
  stage='missing'
  const afterBack=navigations
  let missing
  for(const src of scripts)if((await ctx.request.get(src)).status()===404){missing=src;break}
  assert(missing)
  const failed=p.waitForResponse(r=>r.url()===missing+'?old'&&r.status()===404)
  await p.evaluate(src=>{const s=document.createElement('script');s.src=src+'?old';document.head.append(s)},missing)
  await failed
  await p.getByText(/Step UI has changed/).waitFor()
  assert.equal(p.url(),before)
  assert.equal(navigations,afterBack)
  assert(await p.evaluate(()=>window.inventoryDocument))
  await p.locator('#issued-certificate-title').evaluate(n=>n.scrollIntoView({block:'center'}))
  assert.equal(writes,2)
  await shot('changed',320)
  await download(bundle)
  console.log('PASS conflict fixture, A to B actual JS 404, forced navigations',navigations-afterBack,'writes',writes,'reads',reads,'bundle saved')
  stage='reload'
  await p.getByText('Bundle download started.',{exact:true}).waitFor()
  await p.locator('#leave-title').waitFor({state:'detached'})
  agree=true
  await p.reload()
  assert.deepEqual(prompts,['confirm'])
  await p.locator('footer').filter({hasText:'Build '+tree}).waitFor()
  assert(!(await p.locator('footer').innerText()).includes(tree+'-A'))
  assert.equal(writes,2)
  stage='isolation'
  await p.unroute('**/api/operations/status')
  await resize(1280)
  await p.goto(origin+'/inventory')
  await p.locator('a[href="/issue"]:visible').first().click()
  await p.waitForURL(origin+'/issue')
  await p.getByRole('button',{name:'Start a new request'}).click()
  await p.evaluate(()=>{ location.hash='result' })
  await p.waitForURL(origin+'/issue#result')
  await submit('isolation.example.test')
  await button.waitFor()
  stage='fragment-back'
  await p.locator('#leave-title').waitFor({state:'attached'})
  assert.equal(p.url(),origin+'/issue#result')
  await p.evaluate(()=>history.back())
  await p.waitForURL(origin+'/issue')
  assert(!await dialog.isVisible())
  await button.waitFor()
  stage='approved'
  const historyView=()=>p.evaluate(()=>{
    const nav=window.historyOracle || window.navigation
    return {index:nav.currentEntry.index, urls:nav.entries().map(e=>e.url)}
  })
  const beforeExit=await historyView()
  const leaving=p.goBack({waitUntil:'commit',timeout:3000}).catch(()=>null)
  await dialog.getByRole('button',{name:'Leave page'}).click()
  await leaving
  await p.waitForURL(origin+'/inventory')
  assert.equal(writes,3)
  assert.deepEqual(prompts,['confirm'])
  await p.waitForLoadState('domcontentloaded')
  assert.deepEqual(await historyView(),{...beforeExit,index:beforeExit.index-1})
  await p.goForward()
  await p.waitForURL(origin+'/issue')
  assert.deepEqual(await historyView(),beforeExit)
  assert.equal(writes,3)
  console.log('PASS confirmed Back without resubmission')
  stage='isolation'
  // Keep the native entry keys only as an independent test oracle.
  await p.addInitScript(()=>{
    if(location.search!=='?source=local')return
    const entries=window.navigation
    window.historyOracle=entries
    // Register before the app so an interrupted handoff cannot reach its router.
    window.addEventListener('popstate',event=>{
      if(!event.isTrusted && window.interruptedHandoffs===0){
        window.interruptedHandoffs++
        event.stopImmediatePropagation()
      }
    },true)
    window.historyKeys=()=>entries.entries().map(entry=>entry.key)
    Object.defineProperty(window,'navigation',{value:undefined})
  })
  const prepareLegacy=async cn=>{
    await p.goto(origin+'/inventory?source=local')
    stage='legacy-history'
    await p.locator('a[href="/issue"]:visible').first().click()
    await p.waitForURL(origin+'/issue')
    const guarded=p.url()
    const position=()=>p.evaluate(()=>history.state?.stepUIIndex)
    await p.locator('a[href="/archive"]:visible').first().click()
    await p.getByRole('heading',{name:'Certificate archive',exact:true}).first().waitFor()
    await p.goBack()
    await p.waitForURL(guarded)
    await p.getByRole('button',{name:'Start a new request'}).click()
    const keys=await p.evaluate(()=>{
      if(window.navigation)throw Error('Navigation API still enabled')
      return window.historyKeys()
    })
    const entry=await position()
    assert.ok(Number.isInteger(entry))
    await submit(cn)
    await button.waitFor()
    await p.locator('#leave-title').waitFor({state:'attached'})
    return {guarded,position,entry,keys}
  }
  await prepareLegacy('forward.example.test')
  const legacyView=await historyView()
  await p.evaluate(()=>history.forward())
  await dialog.getByText(/Save the bundle/).waitFor()
  await dialog.getByRole('button',{name:'Leave page'}).click()
  await p.waitForURL(origin+'/archive')
  await p.getByRole('heading',{name:'Certificate archive',exact:true}).first().waitFor()
  await p.locator('#leave-title').waitFor({state:'detached'})
  assert.deepEqual(await historyView(),{...legacyView,index:legacyView.index+1})
  await p.goBack()
  await p.waitForURL(legacyView.urls[legacyView.index])
  assert.deepEqual(await historyView(),legacyView)
  assert.equal(writes,4)
  assert.deepEqual(prompts,['confirm'])
  console.log('PASS confirmed Forward without Navigation API, previous entry preserved')
  const {guarded,position,entry,keys}=await prepareLegacy('account.example.test')
  for(const delta of [-1,1]){
    // Interrupt only the approved synthetic handoff, before the router.
    // The browser's original traversal and automatic return stay real.
    stage='legacy-interrupt'
    await p.evaluate(()=>{window.interruptedHandoffs=0})
    for(const action of ['Leave page','Stay on page']){
      await p.evaluate(step=>history.go(step),delta)
      await dialog.getByText(/Save the bundle/).waitFor()
      await dialog.getByRole('button',{name:action}).click()
      await dialog.waitFor({state:'hidden'})
      await p.waitForFunction(url=>location.href===url,guarded)
      assert.equal(await p.evaluate(()=>window.interruptedHandoffs),1)
      assert.equal(p.url(),guarded)
      assert.equal(await position(),entry)
      assert.deepEqual(await p.evaluate(()=>window.historyKeys()),keys)
      await button.waitFor()
      assert.equal(writes,5)
    }
  }
  console.log('PASS interrupted handoff restores both directions and requires new consent')
  assert.deepEqual(prompts,['confirm'])
  console.log('PASS Stay preserves Back and Forward without Navigation API')
  stage='isolation'
  await change('reader',state.viewer)
  await p.getByText('Administrator access required').waitFor()
  assert.equal(await button.count(),0)
  assert.equal(writes,5)
  for(const path of ['/issue?renew='+rec.id,'/sign-csr/','/inventory/operations/']){
    await p.goto(origin+path)
    await p.getByText('Administrator access required').waitFor()
    assert.equal(await p.locator('#csr_pem,[name=cn]').count(),0)
  }
  console.log('PASS viewer denied signing and operations')
  console.log('PASS account change, writes',writes,'reads',reads)
}
run().catch(e=>{
  console.error('FAIL',stage,e.name,e.stack.match(/scenarios.cjs:\d+/)?.[0]??'')
  process.exitCode=1
}).finally(()=>browser?.close())
