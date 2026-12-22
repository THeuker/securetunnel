import { expect, test as base, type Page } from '@playwright/test'

const port = Number(process.env.ST_E2E_PORT ?? 8710)
const as = { staff: `http://127.0.0.1:${port}`, admin: `http://127.0.0.1:${port + 1}`, viewer: `http://127.0.0.1:${port + 2}`, signedOut: `http://127.0.0.1:${port + 3}` }

// Every test fails on a script error, a console error or a blocked
// Content-Security-Policy or Trusted Types action.
const test = base.extend<{ page: Page }>({
  page: async ({ page }, use) => {
    const problems: string[] = []
    page.on('pageerror', (e) => problems.push('page error: ' + e.message))
    page.on('console', (m) => {
      // Signed out, the app's first look at /api/v1/me is answered 401.
      if (m.type() !== 'error' || (page.url().startsWith(as.signedOut) && m.text().includes('status of 401'))) return
      problems.push('console: ' + m.text())
    })
    await page.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`))
    })
    await use(page)
    expect(problems).toEqual([])
  },
})

test('staff land on the organizations and can open one', async ({ page }) => {
  await page.goto(as.staff + '/')
  await expect(page.getByRole('heading', { name: 'Organizations' })).toBeVisible()
  await expect(page.locator('#signin')).toBeHidden()
  await page.getByRole('link', { name: 'acme' }).click()
  await expect(page).toHaveURL(/#\/orgs\/acme\/resources$/)
  await expect(page.getByRole('cell', { name: 'wiki', exact: true })).toBeVisible()
})

test('every page loads for staff', async ({ page }) => {
  const org = ['resources', 'sites', 'domains', 'policies', 'users', 'service-tokens', 'sign-in', 'admins', 'tokens', 'audit']
  const provider = ['edges', 'staff', 'tokens', 'sign-in', 'audit']
  for (const p of [...org.map((t) => `/orgs/acme/${t}`), ...provider.map((t) => `/provider/${t}`)]) {
    await page.goto(`${as.staff}/#${p}`)
    await expect(page.locator('main h2').first()).toBeVisible()
    await expect(page.getByRole('alert')).toHaveCount(0)
  }
})

test('the policy dry run uses the policies in force', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/policies/admin-panel`)
  await expect(page.getByLabel('Cedar policy')).toContainText('permit')
  await page.getByLabel('User email').fill('ana@acme.test')
  await page.getByLabel('Groups').fill('staff')
  await page.getByLabel('Path').fill('/admin/users')
  await page.getByRole('button', { name: 'Try it' }).click()
  await expect(page.getByText('Allowed', { exact: true })).toBeVisible()
  await expect(page.getByRole('listitem').filter({ hasText: 'admin-panel' }).last()).toBeVisible()
})

test('enrolling a connector shows the commands once', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/sites`)
  await page.getByRole('button', { name: 'New connector' }).first().click()
  await page.getByLabel('Connector name').fill('e2e-1')
  await page.getByRole('button', { name: 'Create enrollment token' }).click()
  await expect(page.getByText(/st connector enroll -server https:\/\/\S+ -token \S+ -ca-sha256 [0-9a-f]{64} -dir e2e-1-state/)).toBeVisible()
  // Or with Docker: one command that enrolls on first start, with the image
  // of this control plane (a development build has none, so latest).
  await page.getByRole('button', { name: 'docker run', exact: true }).click()
  await expect(page.getByRole('button', { name: 'docker run', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await expect(
    page.getByText(
      /^docker run -d --name st-home-e2e-1 --restart unless-stopped -v st-home-e2e-1:\/data -e ST_ENROLL_TOKEN=\S+ ghcr\.io\/theuker\/securetunnel:latest connector -state-dir \/data -server https:\/\/\S+ -ca-sha256 [0-9a-f]{64}$/,
    ),
  ).toBeVisible()
  await expect(page.getByText('st connector enroll')).toHaveCount(0)
  await page.getByRole('button', { name: 'Docker Compose', exact: true }).click()
  await expect(page.getByText(/ST_ENROLL_TOKEN: \S+/)).toBeVisible()
  await expect(page.getByText(/read_only: true/)).toBeVisible()
  await page.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByText('ST_ENROLL_TOKEN')).toHaveCount(0)
  await expect(page.getByText('st connector enroll')).toHaveCount(0)
})

test('text from the API is shown as text, never as markup', async ({ page }) => {
  const evil = '<img src=x onerror="window.__pwned=1">'
  await page.goto(`${as.admin}/#/orgs/acme/policies/+new`)
  await page.getByLabel('Name', { exact: true }).fill('e2e-escape')
  await page.getByLabel('Description').fill(evil)
  await page.getByRole('button', { name: 'Save policy' }).click()
  await expect(page).toHaveURL(/policies\/e2e-escape$/)
  await expect(page.getByRole('link', { name: /e2e-escape/ })).toContainText(evil)
  expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined()
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete policy' }).click()
  await expect(page.getByRole('link', { name: /e2e-escape/ })).toHaveCount(0)
})

test('viewers only read', async ({ page }) => {
  await page.goto(`${as.viewer}/#/orgs/acme/resources`)
  await expect(page.getByRole('cell', { name: 'wiki', exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Add resource' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /Delete/ })).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Admins' })).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Provider' })).toHaveCount(0)
  // Another organization's pages send them back to their own.
  await page.goto(`${as.viewer}/#/orgs/globex/resources`)
  await expect(page).toHaveURL(/#\/orgs\/acme\/resources$/)
})

test('the page sets a fresh style nonce and no script nonce', async ({ page }) => {
  const resp = await page.goto(as.staff + '/')
  const csp = resp!.headers()['content-security-policy']
  const nonce = /'nonce-([\w-]+)'/.exec(csp)![1]
  expect(csp).toContain("script-src 'self';")
  expect(csp).toContain("require-trusted-types-for 'script'")
  expect(await page.locator('meta[name="st-csp-nonce"]').getAttribute('content')).toBe(nonce)
  const again = await page.request.get(as.staff + '/')
  expect(again.headers()['content-security-policy']).not.toContain(nonce)
})

test('service tokens are shown once and can be tried in the dry run', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/service-tokens`)
  await expect(page.getByRole('cell', { name: 'uptime-monitor', exact: true })).toBeVisible()
  await expect(page.getByRole('row').filter({ hasText: 'uptime-monitor' })).toContainText('grafana')
  await page.getByRole('button', { name: 'New service token' }).click()
  await page.getByLabel('Name', { exact: true }).fill('e2e-svt')
  await page.getByRole('button', { name: 'Create token' }).click()
  await expect(page.getByText(/^sts_[a-z2-7]{52}$/)).toBeVisible()
  await expect(page.getByText(/X-St-Service-Token: sts_/)).toBeVisible()
  await page.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByText(/^sts_/)).toHaveCount(0)

  await page.goto(`${as.admin}/#/orgs/acme/policies`)
  await page.getByLabel('Resource').click()
  await page.getByRole('option', { name: /grafana/ }).click()
  await page.getByLabel('As', { exact: true }).click()
  await page.getByRole('option', { name: 'A service token' }).click()
  await page.getByLabel('Service token', { exact: true }).click()
  await page.getByRole('option', { name: 'uptime-monitor' }).click()
  await page.getByRole('button', { name: 'Try it' }).click()
  await expect(page.getByText('Allowed', { exact: true })).toBeVisible()
  await expect(page.getByText('resource/grafana')).toBeVisible()

  await page.goto(`${as.admin}/#/orgs/acme/service-tokens`)
  await page.getByRole('button', { name: 'Delete service token e2e-svt' }).click()
  await page.getByRole('button', { name: 'Delete token' }).click()
  await expect(page.getByRole('cell', { name: 'e2e-svt', exact: true })).toHaveCount(0)
})

test('TCP resources sit behind sign-in unless made public', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/resources`)
  await expect(page.getByRole('row').filter({ hasText: 'ssh.acme.test' })).toContainText('TCP, with st access tcp')
  await expect(page.getByRole('row').filter({ hasText: 'backup' })).toContainText('Only from 198.51.100.7/32')
  await page.getByRole('button', { name: 'Add resource' }).click()
  await page.getByLabel('Type').click()
  await page.getByRole('option', { name: /^TCP/ }).click()
  await page.getByLabel('Name', { exact: true }).fill('e2e-db')
  await page.getByLabel('Hostname').fill('db.acme.test')
  await page.getByLabel('Target in the site').fill('10.0.0.40:5432')
  await page.getByLabel('Allow groups').fill('dba')
  await page.getByRole('button', { name: 'Add resource' }).last().click()
  const row = page.getByRole('row').filter({ hasText: 'e2e-db' })
  await expect(row).toContainText('db.acme.test')
  await expect(row).toContainText('groups dba')
  await row.getByRole('button', { name: 'Delete e2e-db' }).click()
  await page.getByRole('button', { name: 'Delete resource' }).click()
  await expect(page.getByRole('row').filter({ hasText: 'e2e-db' })).toHaveCount(0)
})

test('connectors show the config they applied', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/sites`)
  const row = page.getByRole('row', { name: /nuc-1/ })
  await expect(row).toContainText('Up to date')
  await expect(row).toContainText(/st dev/)
})

test('an organization is headed by its display name, with the short name under it', async ({ page }) => {
  await page.goto(`${as.staff}/#/orgs/globex/resources`)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Globex')
  await expect(page.getByText('globex', { exact: true })).toBeVisible()
  await expect(page.getByLabel('Switch to')).toHaveText('Globex')
  await page.getByLabel('Switch to').click()
  // Display names only; acme has none, so its short name stands in.
  await expect(page.getByRole('option')).toHaveText(['acme', 'Globex'])
  await page.keyboard.press('Escape')
  // Organization admins read their own organization from /orgs too; acme
  // has no display name, so the short name heads the page.
  await page.goto(`${as.admin}/#/orgs/acme/resources`)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('acme')
})

test('a new organization takes its short name from the display name until one is typed', async ({ page }) => {
  await page.goto(`${as.staff}/#/`)
  await page.getByRole('button', { name: 'New organization' }).first().click()
  const display = page.getByLabel('Display name')
  const short = page.getByLabel('Short name')
  // Display name first, on the left; it has the focus.
  await expect(display).toBeFocused()
  const [d, s] = [await display.boundingBox(), await short.boundingBox()]
  expect(d!.x).toBeLessThan(s!.x)

  await display.fill('iAUTOMATION')
  await expect(short).toHaveValue('iautomation')
  await display.fill('Café & Co.')
  await expect(short).toHaveValue('cafe-co')

  // A short name of one's own stays put; emptying it hands it back.
  await short.fill('Cafe')
  await expect(short).toHaveValue('cafe')
  await display.fill('Café & Co. Amsterdam')
  await expect(short).toHaveValue('cafe')
  await short.fill('')
  await display.fill('E2E Holding B.V.')
  await expect(short).toHaveValue('e2e-holding-b-v')

  await page.getByRole('button', { name: 'Create organization' }).click()
  await expect(page).toHaveURL(/#\/orgs\/e2e-holding-b-v\/sites$/)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('E2E Holding B.V.')
})

test('the built-in edge is listed as healthy and cannot be revoked', async ({ page }) => {
  await page.goto(`${as.staff}/#/provider/edges`)
  await expect(page.getByText('Enroll more edges to add regions or capacity.')).toBeVisible()
  const row = page.getByRole('row', { name: /built-in/ })
  await expect(row).toContainText('In the control plane')
  await expect(row).toContainText('Healthy')
  await expect(row).toContainText('Up to date')
  await expect(row).toContainText('Built in')
  await expect(row.getByRole('button', { name: /Revoke/ })).toHaveCount(0)
})

// The identity provider is on another host. The browser must be allowed to
// get there from both sign-in buttons: form-action 'self' also covers the
// redirects after a form, so the organization form must not lead there
// directly. The test identity provider signs in at once and sends the
// browser back to the console's own host, which only the Go test resolves:
// the test stops there, with the code in hand.
for (const [name, start] of [
  ['provider staff', async (page: Page) => page.getByRole('link', { name: 'Sign in as provider staff' }).click()],
  [
    'an organization admin',
    async (page: Page) => {
      await page.getByLabel('Organization').fill('acme')
      await page.getByRole('button', { name: 'Continue' }).click()
    },
  ],
] as const) {
  test(`sign-in as ${name} goes to the identity provider and back`, async ({ browser }) => {
    // The test identity provider has a test certificate.
    const context = await browser.newContext({ ignoreHTTPSErrors: true })
    const page = await context.newPage()
    const problems: string[] = []
    page.on('console', (m) => m.type() === 'error' && !m.text().includes('status of 401') && problems.push(m.text()))
    let back: URL | undefined
    await page.route(
      (url) => url.pathname === '/callback',
      (route) => {
        back = new URL(route.request().url())
        return route.fulfill({ contentType: 'text/plain', body: 'Back at the console' })
      },
    )
    await page.goto(`${as.signedOut}/`)
    await start(page)
    await expect(page.getByText('Back at the console', { exact: true })).toBeVisible()
    expect(back?.searchParams.get('code')).toBeTruthy()
    expect(back?.searchParams.get('state')).toBeTruthy()
    expect(problems).toEqual([])
    await context.close()
  })
}
