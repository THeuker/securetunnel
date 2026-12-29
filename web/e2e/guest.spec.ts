import { chromium, expect, test } from '@playwright/test'
import { as, mailbox, service } from './fixture'

// In a real browser: what it does with the login host's cookies, forms and
// refresh is what matters here.
test('a guest signs in with a code by email', async ({ request }) => {
  const browser = await chromium.launch({ channel: process.env.ST_E2E_BROWSER ?? 'msedge', args: ['--host-resolver-rules=MAP *.test 127.0.0.1'] })
  const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } })
  const problems: string[] = []
  page.on('console', (m) => m.type() === 'error' && !m.text().includes('status of 401') && problems.push(m.text()))
  const app = service('partners.acme.test')
  await page.goto(app + '/shared?x=1')
  await expect(page.getByRole('heading', { name: 'Sign in to partners.acme.test' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Sign in with your account' })).toBeVisible()
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/guest-start.png' })
  await page.getByLabel('Get a code by email').fill('Ada@supplier.test')
  await page.getByRole('button', { name: 'Send the code' }).click()
  await expect(page.getByRole('heading', { name: 'Check your email' })).toBeVisible()
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/guest-code.png' })
  await expect(page.getByLabel('Code')).toBeFocused()

  await page.getByLabel('Code').fill('12')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'That code is not right' })).toBeVisible()

  let code = ''
  await expect(async () => {
    const mails = (await (await request.get(mailbox)).json()) as string[]
    code = /\d{4} \d{4}/.exec(mails.filter((m) => m.includes('To: ada@supplier.test')).at(-1) ?? '')?.[0] ?? ''
    expect(code).not.toBe('')
  }).toPass()
  await page.getByLabel('Code').fill(code)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.waitForURL(app + '/shared?x=1')
  await expect(page.locator('body')).toContainText('partners.acme.test')
  expect(problems).toEqual([])
  await browser.close()
})

test('a PIN opens a service', async () => {
  const browser = await chromium.launch({ channel: process.env.ST_E2E_BROWSER ?? 'msedge', args: ['--host-resolver-rules=MAP *.test 127.0.0.1'] })
  const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } })
  const app = service('menu.acme.test')
  await page.goto(app + '/today')
  await expect(page.getByRole('link', { name: 'Sign in with your account' })).toBeVisible()
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/pin-start.png' })
  await page.getByLabel('Enter the PIN').fill('11112222')
  await page.getByRole('button', { name: 'Open' }).click()
  await expect(page.getByRole('heading', { name: 'That PIN is not right' })).toBeVisible()
  await page.getByLabel('PIN').fill('2468 1357')
  await page.getByRole('button', { name: 'Open' }).click()
  await page.waitForURL(app + '/today')
  await expect(page.locator('body')).toContainText('menu.acme.test')
  await browser.close()
})

// What browsers do with Clear-Site-Data and expired cookies on a redirect is
// what matters here.
test('signing out everywhere leaves nothing of the app in the browser', async () => {
  const browser = await chromium.launch({ channel: process.env.ST_E2E_BROWSER ?? 'msedge', args: ['--host-resolver-rules=MAP *.test 127.0.0.1'] })
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } })
  const page = await context.newPage()
  const app = service('menu.acme.test')
  const enter = async () => {
    await page.getByLabel('Enter the PIN').fill('24681357')
    await page.getByRole('button', { name: 'Open' }).click()
    await page.waitForURL(app + '/vault/one')
  }
  await page.goto(app + '/vault/one')
  await enter()
  await page.evaluate(() => {
    document.cookie = 'appsession=1; Path=/; Secure'
    document.cookie = 'secret=1; Path=/vault; Secure'
    document.cookie = 'elsewhere=1; Path=/; Domain=acme.test; Secure'
    localStorage.setItem('token', '1')
  })
  const names = async () => (await context.cookies(app + '/vault/one')).map((c) => c.name)
  expect(await names()).toEqual(expect.arrayContaining(['appsession', 'secret', 'elsewhere']))

  const console = await context.newPage()
  await console.goto(as.admin + '/#/orgs/acme/users')
  await console.getByRole('button', { name: 'Sign PIN visitors out everywhere' }).click()
  await expect(console.getByRole('heading', { name: 'Sign PIN visitors out everywhere?' })).toBeVisible()
  if (process.env.ST_E2E_SHOTS) await console.screenshot({ path: process.env.ST_E2E_SHOTS + '/sign-out.png' })
  await console.getByRole('button', { name: 'Sign out everywhere', exact: true }).last().click()
  await expect(console.getByRole('heading', { name: 'Sign PIN visitors out everywhere?' })).toBeHidden()

  await expect(async () => {
    await page.reload()
    await expect(page.getByLabel('Enter the PIN')).toBeVisible({ timeout: 1000 })
  }).toPass()
  expect(await names()).not.toEqual(expect.arrayContaining(['appsession']))
  expect(await names()).not.toEqual(expect.arrayContaining(['secret']))
  expect(await names()).toContain('elsewhere') // other websites may use it
  await enter()
  expect(await page.evaluate(() => localStorage.getItem('token'))).toBeNull()
  await browser.close()
})
