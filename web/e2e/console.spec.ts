import type { Page } from '@playwright/test'
import { as, expect, test } from './fixture'

test('staff land on the organizations and can open one', async ({ page }) => {
  await page.goto(as.staff + '/')
  await expect(page.getByRole('heading', { name: 'Organizations' })).toBeVisible()
  await expect(page.locator('#signin')).toBeHidden()
  await page.getByRole('link', { name: 'acme' }).click()
  await expect(page).toHaveURL(/#\/orgs\/acme\/resources$/)
  await expect(page.getByRole('cell', { name: 'wiki', exact: true })).toBeVisible()
})

test('every page loads for staff', async ({ page }) => {
  const org = ['resources', 'sites', 'alerts', 'domains', 'policies', 'users', 'service-tokens', 'sign-in', 'notifications', 'admins', 'tokens', 'audit']
  const provider = ['edges', 'alerts', 'notifications', 'staff', 'tokens', 'sign-in', 'audit']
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
  const calls: string[] = []
  page.on('request', (r) => r.url().endsWith('/policies/e2e-escape') && calls.push(r.method()))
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
  // Confirming the delete in its dialog must not also save the editor.
  expect(calls).toEqual(['PUT', 'DELETE'])
})

test('viewers only read', async ({ page }) => {
  await page.goto(`${as.viewer}/#/orgs/acme/resources`)
  await expect(page.getByRole('cell', { name: 'wiki', exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Add resource' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /Delete/ })).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Admins' })).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Provider' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /Edit|Rename/ })).toHaveCount(0)
  await page.goto(`${as.viewer}/#/orgs/acme/notifications`)
  await expect(page.getByRole('heading', { name: 'Notifications' })).toBeVisible()
  await expect(page.getByRole('button', { name: /Add channel|Send test/ })).toHaveCount(0)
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
    await page.goto(`${as.signedOut}/`)
    // Only watched: Playwright does not reliably intercept redirects.
    const callback = page.waitForRequest((r) => new URL(r.url()).pathname === '/callback')
    await start(page)
    const back = new URL((await callback).url())
    expect(back.searchParams.get('code')).toBeTruthy()
    expect(back.searchParams.get('state')).toBeTruthy()
    expect(problems).toEqual([])
    await context.close()
  })
}

test('a resource is edited in place, keeping its name and type', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/resources`)
  await page.getByRole('button', { name: 'Add resource' }).click()
  await page.getByLabel('Name', { exact: true }).fill('e2e-edit')
  await page.getByLabel('Hostname').fill('edit.acme.test')
  await page.getByLabel('Target in the site').fill('10.0.0.50:80')
  await page.getByRole('button', { name: 'Add resource' }).last().click()
  const row = page.getByRole('row').filter({ hasText: 'e2e-edit' })
  await expect(row).toContainText('10.0.0.50:80')

  await row.getByRole('button', { name: 'Edit e2e-edit' }).click()
  await expect(page.getByRole('heading', { name: 'Edit e2e-edit' })).toBeVisible()
  await expect(page.getByLabel('Name', { exact: true })).toBeDisabled()
  await expect(page.getByLabel('Name', { exact: true })).toHaveValue('e2e-edit')
  await expect(page.getByLabel('Type')).toBeDisabled()
  await expect(page.getByLabel('Hostname')).toBeFocused()
  await page.getByLabel('Target in the site').fill('10.0.0.51:8080')
  await page.getByLabel('Hostname').fill('edited.acme.test')
  await expect(page.getByText('Signed-in users sign in again on the new hostname.')).toBeVisible()
  await page.getByLabel('Allow groups').fill('ops')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByRole('heading', { name: 'Edit e2e-edit' })).toHaveCount(0)
  await expect(row).toContainText('10.0.0.51:8080')
  await expect(row).toContainText('edited.acme.test')
  await expect(row).toContainText('groups ops')

  await row.getByRole('button', { name: 'Delete e2e-edit' }).click()
  await page.getByRole('button', { name: 'Delete resource' }).click()
  await expect(row).toHaveCount(0)
})

test('a site can be deleted once nothing uses it', async ({ page }) => {
  await page.goto(`${as.staff}/#/orgs/globex/sites`)
  // hq has a resource.
  await expect(page.getByRole('button', { name: 'Delete site hq' })).toHaveCount(0)
  await page.getByRole('button', { name: 'Add site' }).click()
  await page.getByLabel('Name').fill('e2e-spare')
  await page.getByRole('button', { name: 'Add site' }).last().click()
  await expect(page.getByRole('heading', { name: 'e2e-spare' })).toBeVisible()
  await page.getByRole('button', { name: 'Delete site e2e-spare' }).click()
  await page.getByRole('button', { name: 'Delete site', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'e2e-spare' })).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'hq' })).toBeVisible()
})

test('organization admins rename their organization; only provider admins delete one', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/resources`)
  await expect(page.getByRole('button', { name: 'Rename' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Delete', exact: true })).toHaveCount(0)

  await page.goto(`${as.staff}/#/`)
  await page.getByRole('button', { name: 'New organization' }).first().click()
  await page.getByLabel('Display name').fill('E2E Doomed')
  await page.getByRole('button', { name: 'Create organization' }).click()
  await expect(page).toHaveURL(/#\/orgs\/e2e-doomed\/sites$/)

  await page.getByRole('button', { name: 'Rename' }).click()
  const field = page.getByRole('dialog').getByLabel('Display name')
  await expect(field).toHaveValue('E2E Doomed')
  await field.fill('E2E Doomed Inc.')
  await page.getByRole('button', { name: 'Save' }).click()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('E2E Doomed Inc.')
  await expect(page.getByText('e2e-doomed', { exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  const dialog = page.getByRole('alertdialog')
  await expect(dialog).toContainText('This deletes 0 sites, 0 connectors, 0 resources, 0 users and 0 admins')
  const go = dialog.getByRole('button', { name: 'Delete organization' })
  await dialog.getByLabel('Type e2e-doomed to confirm').fill('E2E Doomed Inc.')
  await expect(go).toBeDisabled()
  await dialog.getByLabel('Type e2e-doomed to confirm').fill('e2e-doomed')
  await go.click()
  await expect(page).toHaveURL(/#\/$/)
  await expect(page.getByRole('heading', { name: 'Organizations' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'acme' })).toBeVisible()
  await expect(page.getByText('E2E Doomed Inc.')).toHaveCount(0)
})

test('open alerts show on the overview and lead to the alerts page', async ({ page }) => {
  await page.goto(`${as.staff}/#/`)
  await page.getByRole('link', { name: '1 open alert' }).click()
  await expect(page).toHaveURL(/#\/orgs\/acme\/alerts$/)
  const open = page.getByRole('region', { name: 'Open' })
  await expect(open.getByRole('row').filter({ hasText: 'Sign-in secret expiring' })).toContainText('Sign-in for acme')
  await open.getByRole('link', { name: 'Go to the page' }).click()
  await expect(page).toHaveURL(/#\/orgs\/acme\/sign-in$/)
  await expect(page.getByText('Secret expires')).toBeVisible()

  // Staff see every organization's, with the organization.
  await page.goto(`${as.staff}/#/provider/alerts`)
  await expect(page.getByRole('region', { name: 'Open' }).getByRole('row').filter({ hasText: 'Sign-in secret expiring' })).toContainText('acme')
  // Organizations without alerts get no count.
  await page.goto(`${as.staff}/#/`)
  await expect(page.getByRole('row').filter({ hasText: 'Globex' })).not.toContainText('alert')
})

test('provider channels are tested, and a webhook shows its signing secret once', async ({ page }) => {
  await page.goto(`${as.staff}/#/provider/notifications`)
  const noc = page.getByRole('row').filter({ hasText: 'NOC' })
  await expect(noc).toContainText('Slack')
  await expect(noc).toContainText('Sent')
  await noc.getByRole('button', { name: 'Send a test to NOC' }).click()
  await expect(noc.getByRole('status')).toHaveText('Test sent')

  await page.getByRole('button', { name: 'Add channel' }).click()
  await page.getByLabel('Name').fill('e2e-psa')
  await page.getByLabel('Type').click()
  await page.getByRole('option', { name: 'Webhook' }).click()
  await page.getByLabel('Webhook URL').fill('http://127.0.0.1:9/hook')
  await page.getByLabel('Certificate about to expire').uncheck()
  await page.getByRole('button', { name: 'Add channel' }).last().click()
  const secret = page.getByRole('region', { name: 'Signing secret for e2e-psa' })
  await expect(secret.locator('code')).toHaveText(/^[0-9a-f]{64}$/)
  await secret.getByRole('button', { name: 'Done' }).click()
  await expect(secret).toHaveCount(0)
  const row = page.getByRole('row').filter({ hasText: 'e2e-psa' })
  await expect(row).toContainText('127.0.0.1:9')
  await expect(row).toContainText('Connector offline, Connector without a tunnel, Edge offline, Config rejected, Sign-in secret expiring')
  await expect(row).not.toContainText('Certificate')
  await row.getByRole('button', { name: 'Delete e2e-psa' }).click()
  await page.getByRole('button', { name: 'Delete channel' }).click()
  await expect(row).toHaveCount(0)
})

test('organization admins add their own channels', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/notifications`)
  await expect(page.getByText('No channels yet')).toBeVisible()
  await page.getByRole('button', { name: 'Add channel' }).click()
  // The server has no mail set up, so email is not offered.
  await page.getByLabel('Type').click()
  await expect(page.getByRole('option')).toHaveText(['Microsoft Teams', 'Slack', 'Webhook'])
  await page.keyboard.press('Escape')
  await expect(page.getByText('It must be a public https address.')).toBeVisible()
  await page.getByLabel('Name').fill('IT team')
  await page.getByLabel('Webhook URL').fill('https://example.invalid/workflows/abc')
  await page.getByRole('button', { name: 'Add channel' }).last().click()
  const row = page.getByRole('row').filter({ hasText: 'IT team' })
  await expect(row).toContainText('Microsoft Teams')
  await expect(row).toContainText('example.invalid')
  await expect(row).not.toContainText('abc')
  await expect(row).toContainText('All')
  await row.getByRole('button', { name: 'Delete IT team' }).click()
  await page.getByRole('button', { name: 'Delete channel' }).click()
  await expect(row).toHaveCount(0)
})

test('how it works opens from the menu, without what the provider runs', async ({ page }) => {
  await page.goto(as.admin + '/')
  await page.getByRole('button', { name: 'ana@acme.test' }).click()
  await page.getByRole('menuitem', { name: 'How it works' }).click()
  await expect(page.getByText('How it works, 1 of 5')).toBeVisible()
  await expect(page.getByText('wiki.acme.test')).toBeVisible()
  for (let i = 0; i < 4; i++) {
    await expect(page.getByRole('heading', { name: 'The edge is the front door' })).toHaveCount(0)
    await page.getByRole('button', { name: 'Next' }).click()
  }
  await page.getByRole('button', { name: 'Go to the console' }).click()
  await expect(page.getByRole('cell', { name: 'wiki', exact: true })).toBeVisible()
  await expect(page.getByRole('region', { name: 'Getting started' })).toHaveCount(0)
})

test('staff let an organization use staff sign-in, and take it back', async ({ page }) => {
  await page.goto(as.staff + '/#/orgs/globex/sign-in')
  await page.getByRole('button', { name: 'Use staff sign-in' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Use staff sign-in' }).click()
  await expect(page.getByRole('heading', { name: 'This organization uses staff sign-in' })).toBeVisible()
  await page.getByRole('button', { name: 'Stop using it' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Stop using it' }).click()
  await expect(page.getByText('No identity provider yet')).toBeVisible()
})
