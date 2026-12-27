// The same pinned Playwright client as CI, with a private local Chromium profile.
const { chromium } = require(process.env.HOME + '/browser')
const [origin, version, tree] = process.argv.slice(2)
const password = require('node:fs').readFileSync(0, 'utf8')

async function check() {
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    chromiumSandbox: true,
    args: ['--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost']
  })
  try {
    const page = await browser.newPage()
    await page.route('**/*', route =>
      new URL(route.request().url()).origin === origin ? route.continue() : route.abort())
    await page.goto(origin)
    await page.fill('#username', 'operator')
    await page.fill('#password', password)
    await page.press('#password', 'Enter')
    const footer = page.locator('footer')
    await footer.waitFor()
    if ((await footer.innerText()).trim() !== 'Step UI · ' + version + ' · Build ' + tree)
      throw Error('wrong panel build')
    console.log('PASS rendered footer', version, tree)
  } finally {
    await browser.close()
  }
}
check().catch(() => { console.log('FAIL browser login or rendered footer'); process.exitCode = 1 })
