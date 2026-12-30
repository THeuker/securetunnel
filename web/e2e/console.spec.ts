import type { Page } from '@playwright/test'
import { as, expect, test } from './fixture'

// A whole address in the first part is taken apart.
async function setAddress(page: Page, address: string) {
  await page.getByLabel('Public address').fill(address)
}

test('staff land on the organizations and can open one', async ({ page }) => {
  await page.goto(as.staff + '/')
  await expect(page.getByRole('heading', { name: 'Organizations' })).toBeVisible()
  await expect(page.locator('#signin')).toBeHidden()
  await page.getByRole('link', { name: 'acme' }).click()
  await expect(page).toHaveURL(/#\/orgs\/acme\/resources$/)
  await expect(page.getByRole('cell', { name: 'wiki', exact: true })).toBeVisible()
})

test('every page loads for staff', async ({ page }) => {
  const org = ['resources', 'sites', 'alerts', 'access-log', 'domains', 'policies', 'users', 'service-tokens', 'sign-in', 'notifications', 'admins', 'tokens', 'audit']
  const provider = ['edges', 'policy-templates', 'alerts', 'notifications', 'staff', 'tokens', 'sign-in', 'audit']
  for (const p of [...org.map((t) => `/orgs/acme/${t}`), ...provider.map((t) => `/provider/${t}`)]) {
    await page.goto(`${as.staff}/#${p}`)
    await expect(page.locator('main h2').first()).toBeVisible()
    await expect(page.getByRole('alert')).toHaveCount(0)
  }
})

test('guests are listed with who can open a service', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/access`)
  const row = page.getByRole('row').filter({ hasText: 'partners' })
  await expect(row).toContainText('Everyone who signs in, and guests ada@supplier.test')
  await row.getByRole('button').first().click()
  await expect(page.getByLabel('Guests (optional)')).toHaveValue('ada@supplier.test')
})

test('the access log finds what failed and who was refused', async ({ page }) => {
  await page.goto(`${as.viewer}/#/orgs/acme/access-log`)
  await expect(page.getByRole('row').filter({ hasText: '62' })).toContainText('dana@acme.test')
  await page.getByLabel('Show', { exact: true }).click()
  await page.getByRole('option', { name: 'Failed' }).click()
  await expect(page.getByRole('row').filter({ hasText: 'i/o timeout' })).toBeVisible()
  await expect(page.getByText('eve@acme.test')).toHaveCount(0)
  await page.getByLabel('Show', { exact: true }).click()
  await page.getByRole('option', { name: 'Everything' }).click()
  await page.getByLabel('Search').fill('eve@')
  await expect(page.getByRole('row').filter({ hasText: 'No rule lets them in' })).toBeVisible()
  await expect(page.getByText('dana@acme.test')).toHaveCount(0)
  await expect(page).toHaveURL(/q=eve/)
  await page.getByLabel('Search').fill('nobody-like-this')
  await expect(page.getByText('Nothing matches')).toBeVisible()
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
  await expect(page.getByLabel('Connector name')).toHaveValue('connector')
  await page.getByLabel('Connector name').fill('e2e-1')
  await page.getByRole('button', { name: 'Get the command' }).click()
  // Docker first: one command that enrolls on first start, with the image
  // of this control plane (a development build has none, so latest).
  await expect(page.getByRole('button', { name: 'Docker', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await expect(
    page.getByText(
      /^docker run -d --name st-home-e2e-1 --restart unless-stopped -v st-home-e2e-1:\/data -e ST_ENROLL_TOKEN=\S+ ghcr\.io\/theuker\/securetunnel:latest connector -state-dir \/data -server https:\/\/\S+ -ca-sha256 [0-9a-f]{64}$/,
    ),
  ).toBeVisible()
  await expect(page.getByText('st connector enroll')).toHaveCount(0)
  await page.getByRole('button', { name: 'Docker Compose', exact: true }).click()
  await expect(page.getByText(/ST_ENROLL_TOKEN: \S+/)).toBeVisible()
  await expect(page.getByText(/read_only: true/)).toBeVisible()
  await page.getByRole('button', { name: 'Without Docker', exact: true }).click()
  await expect(page.getByText(/st connector enroll -server https:\/\/\S+ -token \S+ -ca-sha256 [0-9a-f]{64} -dir e2e-1-state/)).toBeVisible()
  await expect(page.getByRole('status').filter({ hasText: 'Waiting for e2e-1' })).toBeVisible()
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

test('a UDP service gets a port and no sign-in', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/publish`)
  await page.getByRole('radio', { name: /^A UDP service/ }).check()
  await expect(page.getByLabel('Ask people to sign in')).toHaveCount(0)
  await expect(page.getByText('Anyone on the internet can send to this.')).toBeVisible()
  await page.getByLabel('Address inside your network').fill('127.0.0.1:9')
  await page.getByLabel('Name', { exact: true }).fill('E2E UDP')
  await page.getByLabel('UDP port on the edges').fill(String(20000 + Math.floor(Math.random() * 20000)))
  await page.getByLabel('Only allow certain addresses').check()
  await page.getByLabel('IP addresses').fill('198.51.100.7')
  await page.getByRole('button', { name: 'Publish' }).click()
  await expect(page.getByText('E2E UDP is published')).toBeVisible()
  await expect(page.getByText(/^UDP port \d+ on every edge$/)).toBeVisible()
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/udp.png', fullPage: true })
  await page.goto(`${as.admin}/#/orgs/acme/resources`)
  const row = page.getByRole('row').filter({ hasText: 'E2E UDP' })
  await expect(row).toContainText('UDP port on every edge')
  await row.getByRole('button', { name: 'Edit E2E UDP' }).click()
  await expect(page.getByLabel('Address inside your network')).toHaveValue('127.0.0.1:9')
  await expect(page.getByLabel('IP addresses')).toHaveValue('198.51.100.7')
})

test('a PIN is set, kept, changed and removed', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/policies`)
  const item = page.getByRole('listitem').filter({ hasText: 'grafana' })
  const open = () => item.getByRole('button', { name: 'Change who can open grafana' }).click()
  const save = async () => {
    await item.getByRole('button', { name: 'Save' }).click()
    await expect(item.getByRole('button', { name: 'Save' })).toHaveCount(0)
  }
  await open()
  await item.getByLabel('PIN (optional)').fill('1234')
  await item.getByRole('button', { name: 'Save' }).click()
  await expect(item.getByText('The PIN needs at least 8 digits or letters.')).toBeVisible()
  await item.getByRole('button', { name: 'Generate PIN' }).click()
  await expect(item.getByLabel('PIN (optional)')).toHaveValue(/^\d{4} \d{4}$/)
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/pin-field.png' })
  await save()
  await expect(item).toContainText('and anyone with the PIN')
  await open()
  await expect(item.getByText('Anyone with the PIN also gets in.')).toBeVisible()
  await item.getByRole('button', { name: 'Change the PIN' }).click()
  await item.getByRole('button', { name: 'Keep the old PIN' }).click()
  await save()
  await expect(item).toContainText('and anyone with the PIN')
  await open()
  await item.getByRole('button', { name: 'Remove it' }).click()
  await save()
  await expect(item).not.toContainText('PIN')
})

test('a policy template is written once and shows at the organizations it is for', async ({ page }) => {
  await page.goto(`${as.staff}/#/provider/policy-templates`)
  await page.getByRole('button', { name: 'New template' }).click()
  // A ready-made one needs only organizations.
  await page.getByRole('button', { name: 'Save template' }).click()
  await expect(page.getByText('Choose at least one organization')).toBeVisible()
  await page.getByLabel('acme', { exact: true }).check()
  await expect(page.getByText('Applies to every service with sign-in at acme')).toBeVisible()
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/template-new.png', fullPage: true })

  // It can be tried first: guests are out, others are not.
  await page.getByLabel('Resource', { exact: true }).click()
  await page.getByRole('option', { name: /^partners/ }).click()
  await page.getByLabel('User email').fill('ada@supplier.test')
  await page.getByLabel('Signs in as a guest').check()
  await page.getByRole('button', { name: 'Try it' }).click()
  await expect(page.getByText('Denied', { exact: true })).toBeVisible()
  await expect(page.getByText('provider/no-guests-or-pins')).toBeVisible()
  await page.getByLabel('Signs in as a guest').uncheck()
  await page.getByRole('button', { name: 'Try it' }).click()
  await expect(page.getByText('Allowed', { exact: true })).toBeVisible()

  // Another kind, with a name of its own.
  await page.getByRole('radio', { name: /Only from certain addresses/ }).check()
  await page.getByLabel('IP addresses').fill('127.0.0.0/8, 203.0.113.7')
  await page.getByLabel('Name', { exact: true }).fill('Office only')
  await page.getByLabel('Description (optional)').fill('Agreed in the contract')
  await page.getByRole('button', { name: 'Save template' }).click()
  const row = page.getByRole('row').filter({ hasText: 'Office only' })
  await expect(row).toContainText('Only from 127.0.0.0/8, 203.0.113.7')
  await expect(row).toContainText('acme')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/templates.png', fullPage: true })

  // Its admins see it, in both modes, and cannot change it; others do not.
  await page.goto(`${as.admin}/#/orgs/acme/policies`)
  const rules = page.getByRole('region', { name: 'Set by your provider' })
  await expect(rules).toContainText('Office only')
  await expect(rules).toContainText('Agreed in the contract')
  await expect(rules.getByRole('link')).toHaveCount(0)
  await expect(rules.getByRole('button')).toHaveCount(0)
  await page.getByRole('button', { name: 'Advanced', exact: true }).click()
  await expect(rules).toContainText('context.ip.isInRange')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/template-org.png', fullPage: true })
  await page.goto(`${as.staff}/#/orgs/globex/policies`)
  await expect(page.getByRole('heading', { name: 'Access', exact: true })).toBeVisible()
  await expect(rules).toHaveCount(0)

  // Your own rule starts from the one there is.
  await page.goto(`${as.staff}/#/provider/policy-templates`)
  await page.getByRole('button', { name: 'Edit Office only' }).click()
  await expect(page.getByLabel('IP addresses')).toHaveValue('127.0.0.0/8, 203.0.113.7')
  await page.getByRole('radio', { name: /Your own rule/ }).check()
  await expect(page.getByLabel('Cedar policy')).toContainText('context.ip.isInRange')
  await expect(page.getByText('This rule names a service')).toHaveCount(0)
  await page.getByRole('button', { name: 'Cancel' }).click()

  // It can use each organization's own offices, filled in on the spot.
  await page.getByRole('button', { name: 'Edit Office only' }).click()
  await page.getByLabel('Also each organization’s own office addresses').check()
  await page.getByLabel('IP addresses (optional)').fill('')
  await page.getByLabel('Globex', { exact: true }).check()
  await expect(page.getByText('Not applied at acme, Globex until')).toBeVisible()
  await expect(page.getByText('It does not apply here yet')).toBeVisible()
  await page.getByLabel('Office addresses of acme').fill('127.0.0.0/8')
  await page.getByLabel('User email').fill('ana@acme.test')
  for (const [ip, result] of [['198.51.100.9', 'Denied'], ['127.0.0.1', 'Allowed']]) {
    await page.getByLabel('Resource', { exact: true }).click()
    await page.getByRole('option', { name: /^wiki/ }).click()
    await page.getByLabel('Client address').fill(ip)
    await page.getByRole('button', { name: 'Try it' }).click()
    await expect(page.getByText(result, { exact: true })).toBeVisible()
  }
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/template-offices.png', fullPage: true })
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(row).toContainText('Only from each organization’s own offices')
  await expect(row).toContainText('Not applied at Globex: no office addresses')
  await page.goto(`${as.staff}/#/orgs/globex/policies`)
  await expect(rules).toContainText('Not applied: no office addresses')
  await page.goto(`${as.admin}/#/orgs/acme/policies`)
  await expect(rules).toContainText('Only from 127.0.0.0/8')
  await page.goto(`${as.staff}/#/provider/policy-templates`)

  // A new one starts from an example, which names a group.
  await page.getByRole('button', { name: 'New template' }).click()
  await page.getByRole('radio', { name: /Your own rule/ }).check()
  await expect(page.getByText('This rule names a service')).toBeVisible()
  await page.getByRole('button', { name: 'Cancel' }).click()

  await page.getByRole('button', { name: 'Edit Office only' }).click()
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete template' }).click()
  await expect(page.getByText('No templates yet')).toBeVisible()
})

test('viewers only read', async ({ page }) => {
  await page.goto(`${as.viewer}/#/orgs/acme/resources`)
  await expect(page.getByRole('cell', { name: 'wiki', exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Publish a service' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /Delete/ })).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Admins' })).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Provider' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /Edit|Rename/ })).toHaveCount(0)
  await page.goto(`${as.viewer}/#/orgs/acme/notifications`)
  await expect(page.getByRole('heading', { name: 'Notifications' })).toBeVisible()
  await expect(page.getByRole('button', { name: /Add channel|Send test/ })).toHaveCount(0)
  await page.goto(`${as.viewer}/#/orgs/acme/policies`)
  await expect(page.getByText('Everyone who signs in').first()).toBeVisible()
  await expect(page.getByRole('button', { name: /^Change/ })).toHaveCount(0)
  await page.goto(`${as.viewer}/#/orgs/acme/publish`)
  await expect(page).toHaveURL(/#\/orgs\/acme\/resources$/)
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
  await page.getByRole('button', { name: 'Advanced', exact: true }).click()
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
  await expect(page.getByRole('row').filter({ hasText: 'backup' })).toContainText('From 198.51.100.7')
  await page.getByRole('link', { name: 'Publish a service' }).click()
  await expect(page.getByRole('heading', { name: 'What do you want to publish?' })).toBeVisible()
  await page.getByRole('radio', { name: /^Another TCP service/ }).check()
  await page.getByLabel('Address inside your network').fill('10.0.0.40')
  await page.getByLabel('Name', { exact: true }).fill('E2E DB')
  await page.getByRole('button', { name: 'Publish', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('Add the port')
  await page.getByLabel('Address inside your network').fill('10.0.0.40:5432')
  await setAddress(page, 'db.acme.test')
  // Without sign-in it gets an open port instead of an address.
  await page.getByLabel('Ask people to sign in').uncheck()
  await expect(page.getByText('Anyone on the internet can open this.')).toBeVisible()
  await expect(page.getByLabel('Port on the edges')).toBeVisible()
  await page.getByLabel('Ask people to sign in').check()
  await page.getByRole('button', { name: 'Advanced', exact: true }).click()
  await page.getByRole('radio', { name: 'Only these people' }).check()
  await page.getByLabel('Groups', { exact: true }).fill('dba')
  await page.getByRole('button', { name: 'Publish', exact: true }).click()
  await expect(page.getByText('st access tcp db.acme.test -listen 127.0.0.1:15432')).toBeVisible()
  await page.getByRole('link', { name: 'See all services' }).click()
  const row = page.getByRole('row').filter({ hasText: 'E2E DB' })
  await expect(row).toContainText('db.acme.test')
  await expect(row).toContainText('Group dba')
  await row.getByRole('button', { name: 'Delete E2E DB' }).click()
  await page.getByRole('button', { name: 'Delete resource' }).click()
  await expect(page.getByRole('row').filter({ hasText: 'E2E DB' })).toHaveCount(0)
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

// A nonce is random, so it may look like the start of the placeholder.
test('styles work with a nonce that starts with underscores', async ({ page }) => {
  const nonce = '__ygetMF1ck8A3CNVNqVWlTu'
  await page.route(`${as.staff}/`, async (route) => {
    const r = await route.fetch()
    const was = /name="st-csp-nonce" content="([^"]+)"/.exec(await r.text())![1]
    const headers = r.headers()
    headers['content-security-policy'] = headers['content-security-policy'].replaceAll(was, nonce)
    await route.fulfill({ response: r, headers, body: (await r.text()).replaceAll(was, nonce) })
  })
  await page.goto(`${as.staff}/#/orgs/globex/resources`)
  await page.getByLabel('Switch to').click()
  await expect(page.getByRole('option')).toHaveText(['acme', 'Globex'])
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
  await expect(page.getByText('With a second edge on another server')).toBeVisible()
  const row = page.getByRole('row', { name: /built-in/ })
  await expect(row).toContainText('In the control plane')
  await expect(row).toContainText('Healthy')
  await expect(row).toContainText('Up to date')
  await expect(row).toContainText('Built in')
  await expect(row.getByRole('button', { name: /Revoke/ })).toHaveCount(0)
})

test('adding an edge gives a Compose file with its address and ports', async ({ page }) => {
  await page.goto(`${as.staff}/#/provider/edges`)
  await page.getByRole('button', { name: 'New edge' }).click()
  await page.getByLabel('Edge name').fill('ams-2')
  await page.getByLabel('Public IP address of its server').fill('203.0.113.7')
  await page.getByRole('button', { name: 'Add edge' }).click()
  const panel = page.getByRole('region', { name: 'Run ams-2 on its own server' })
  await expect(panel).toContainText('command: ["edge", "-state-dir", "/data"]')
  await expect(panel).toContainText('443/udp')
  await expect(panel.getByRole('status')).toContainText('The edge is running and up to date')
  await expect(panel.getByLabel('Waiting')).toHaveCount(3)
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/edge-new.png', fullPage: true })
  await panel.getByRole('button', { name: 'Without Docker' }).click()
  await expect(panel).toContainText('st edge -state-dir ams-2-state')
})

// The preview has no second server, so the answers are made up here.
test('DNS records for a second edge show once it is ready', async ({ page }) => {
  const base = { status: 'active', created_at: '2026-01-01T00:00:00Z', last_seen: new Date().toISOString(), config_version: 3, config_current: true, version: 'v0.1.19' }
  let ready = false
  await page.route('**/api/v1/edges', (r) =>
    r.fulfill({
      json: [
        { ...base, id: 'b', name: 'built-in', builtin: true, health: 'healthy', address: '203.0.113.1:443', connectors: 3, ready: true },
        ready
          ? { ...base, id: 'e', name: 'ams-2', address: '203.0.113.7:443', connectors: 3, no_certificates: [], ready: true }
          : { ...base, id: 'e', name: 'ams-2', address: '203.0.113.7:443', connectors: 1, waiting_count: 2, waiting: [{ org: 'acme', site: 'hq', name: 'nas' }, { org: 'globex', site: 'hq', name: 'nuc', old: true }], no_certificates: [], ready: false },
      ],
    }),
  )
  await page.route('**/api/v1/edges/dns', (r) =>
    r.fulfill({ json: { names: ['*.st.example.com'], api: 'api.st.example.com', api_address: '203.0.113.1', edges: [{ name: 'built-in', addresses: ['203.0.113.1'], state: 'in' }, { name: 'ams-2', addresses: ['203.0.113.7'], state: 'out' }] } }),
  )
  await page.goto(`${as.staff}/#/provider/edges`)
  const row = page.getByRole('row', { name: /ams-2/ })
  await expect(row).toContainText('Getting ready')
  await expect(row).toContainText('1 of 3')
  await expect(row).toContainText('Update first: nuc (globex). No tunnel yet: nas (acme).')
  const dns = page.getByRole('region', { name: 'DNS' })
  await expect(dns).toContainText('Wait until it is ready before you add it.')
  await expect(dns.getByText('Then send visitors to ams-2 too.')).toHaveCount(0)
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/edges-waiting.png', fullPage: true })
  ready = true
  await expect(dns.getByText('Then send visitors to ams-2 too.')).toBeVisible({ timeout: 15_000 })
  await expect(dns).toContainText('First keep the API on the first server.')
  await expect(dns).toContainText('203.0.113.7')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/edges-ready.png', fullPage: true })
  await page.getByRole('button', { name: 'Change the address of ams-2' }).click()
  await expect(page.getByLabel('Public IP address')).toHaveValue('203.0.113.7')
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

test('a domain says which DNS records it needs, and when they work', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/domains`)
  const fine = page.getByRole('region', { name: 'acme-apps.example' })
  await expect(fine).toContainText('Ready. Choose it when you publish or edit a service.')
  await expect(fine).toContainText('Done. We have verified domain ownership.')
  await expect(fine).toContainText('Every address under acme-apps.example leads here.')
  await expect(fine).not.toContainText('Keep this record')
  const card = page.getByRole('region', { name: 'example.com', exact: true })
  await expect(card).toContainText('Not ready yet')
  await expect(card).toContainText('_securetunnel-challenge.example.com')
  await expect(card).toContainText('*.example.com')
  await expect(card).toContainText('Add this record too, and keep it.')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/domains.png', fullPage: true })

  // What DNS can say, one after the other.
  let dns: object = {}
  await page.route('**/domains/acme-apps.example/dns', (r) => r.fulfill({ json: dns }))
  const wild = { hostname: '*.acme-apps.example', state: 'ok', certificate: false }
  dns = { proven: true, edge: ['203.0.113.7'], wildcard: { ...wild, state: 'elsewhere', found: ['198.51.100.9'] }, hosts: [{ hostname: 'a.acme-apps.example', state: 'elsewhere', found: ['198.51.100.9'], certificate: false }] }
  await page.reload()
  await expect(fine).toContainText('leads to 198.51.100.9 instead of 203.0.113.7')
  await expect(fine.getByRole('listitem')).toHaveCount(2)
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/domains-elsewhere.png', fullPage: true })
  dns = { proven: true, edge: ['203.0.113.7'], wildcard: wild, hosts: [{ hostname: 'acme-apps.example', state: 'missing', certificate: false }, { hostname: 'b.acme-apps.example', state: 'ok', certificate: false }] }
  await fine.getByRole('button', { name: /Check the DNS records/ }).click()
  await expect(fine).toContainText('use an A record to 203.0.113.7')
  await expect(fine).toContainText('Its certificate is on its way')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/domains-host.png', fullPage: true })

  // The record appears: verified without a click.
  let verified = 0
  await page.route('**/domains/example.com/verify', (r) => (verified++, r.fulfill({ json: {} })))
  await page.route('**/domains/example.com/dns', (r) => r.fulfill({ json: { proven: true, edge: ['203.0.113.7'], wildcard: { hostname: '*.example.com', state: 'missing', certificate: false }, hosts: [] } }))
  await card.getByRole('button', { name: /Check the DNS records/ }).click()
  await expect.poll(() => verified).toBe(1)
})

test('a domain that is no longer verified says which services are off', async ({ page }) => {
  const gone = { name: 'acme.test', verified: false, lapsed_at: '2030-01-01T00:00:00Z', txt_name: '_securetunnel-challenge.gone.example', txt_value: 'securetunnel-domain-verification=abc' }
  await page.route('**/orgs/acme/domains', (r) => r.fulfill({ json: [{ ...gone, name: 'gone.example' }] }))
  await page.route('**/domains/gone.example/dns', (r) => r.fulfill({ json: { proven: false, edge: ['203.0.113.7'], wildcard: { hostname: '*.gone.example', state: 'ok', certificate: false }, hosts: [] } }))
  await page.route('**/orgs/acme/resources', async (r) => {
    const list = await (await r.fetch()).json()
    await r.fulfill({ json: [...list, { ...list[0], name: 'lost', label: 'Lost', hostname: 'lost.gone.example' }] })
  })
  await page.goto(`${as.admin}/#/orgs/acme/resources`)
  await expect(page.getByText('Off: gone.example is no longer verified')).toHaveCount(1)
  await expect(page.getByRole('row').filter({ hasText: 'lost.gone.example' })).toContainText('Off:')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/lapsed-resources.png', fullPage: true })
  await page.getByRole('link', { name: 'no longer verified' }).click()
  const card = page.getByRole('region', { name: 'gone.example' })
  await expect(card).toContainText('Services under it are off until the TXT record is back.')
  await expect(card).toContainText('The record is gone from your DNS. Add it again, and keep it.')
  await expect(card).toContainText('_securetunnel-challenge.gone.example')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/lapsed-domain.png', fullPage: true })
})

test('publishing under a domain that does not lead here says so', async ({ page }) => {
  await page.route('**/resources/wiki/check', (r) => r.fulfill({ json: { result: 'ok' } }))
  await page.route('**/domains/acme-apps.example/dns', (r) =>
    r.fulfill({ json: { proven: true, edge: ['203.0.113.7'], wildcard: { hostname: '*.acme-apps.example', state: 'missing', certificate: false }, hosts: [{ hostname: 'e2e-lost.acme-apps.example', state: 'missing', certificate: false }] } }),
  )
  await page.route('**/resources/e2e-lost/check', (r) => r.fulfill({ json: { result: 'ok' } }))
  await page.goto(`${as.admin}/#/orgs/acme/publish`)
  await page.getByLabel('Address inside your network').fill('10.0.0.51')
  await page.getByLabel('Name', { exact: true }).fill('E2E Lost')
  await page.getByLabel('Domain').click()
  await page.getByRole('option', { name: 'acme-apps.example' }).click()
  await page.getByRole('button', { name: 'Publish', exact: true }).click()
  const check = page.getByRole('region', { name: 'Is E2E Lost working?' })
  await expect(check).toContainText('E2E Lost answers, but its public address does not work yet')
  await expect(check).toContainText('*.acme-apps.example')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/published-lost.png', fullPage: true })
})

test('a resource is edited in place, and its label can change', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/publish`)
  await page.getByLabel('Address inside your network').fill('10.0.0.50')
  await page.getByLabel('Name', { exact: true }).fill('E2E Edit')
  // The address follows the name, until someone changes it.
  await expect(page.getByLabel('Public address')).toHaveValue('e2e-edit')
  await expect(page.getByLabel('Domain')).toHaveText('acme.test')
  await expect(page.getByText('Opens at e2e-edit.acme.test')).toBeVisible()
  await page.getByLabel('Domain').click()
  // Verified domains, and not example.com, which waits for its DNS record.
  await expect(page.getByRole('option')).toHaveText(['acme.test', 'acme-apps.example'])
  await page.getByRole('option', { name: 'acme-apps.example' }).click()
  await expect(page.getByText('Opens at e2e-edit.acme-apps.example')).toBeVisible()
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/address.png', fullPage: true })
  await setAddress(page, 'edit.acme.test')
  await expect(page.getByLabel('Public address')).toHaveValue('edit')
  await expect(page.getByLabel('Domain')).toHaveText('acme.test')
  await page.getByRole('button', { name: 'Publish', exact: true }).click()
  await page.getByRole('link', { name: 'See all services' }).click()
  const row = page.getByRole('row').filter({ hasText: 'E2E Edit' })
  await expect(row).toContainText('10.0.0.50:80')

  await row.getByRole('button', { name: 'Edit E2E Edit' }).click()
  await expect(page.getByRole('heading', { name: 'Edit E2E Edit' })).toBeVisible()
  await expect(page.getByLabel('Name', { exact: true })).toHaveValue('E2E Edit')
  await expect(page.getByLabel('Address inside your network')).toBeFocused()
  await page.getByLabel('Address inside your network').fill('https://10.0.0.51:8080/login')
  await page.getByLabel('Accept a self-signed certificate').check()
  await page.getByLabel('Public address').fill('edited')
  await page.getByLabel('Name', { exact: true }).fill('E2E Edited, twice')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/edit.png', fullPage: true })
  await expect(page.getByText('Signed-in users sign in again on the new address.')).toBeVisible()
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByRole('heading', { name: 'Edit E2E Edit' })).toHaveCount(0)
  await expect(row).toContainText('10.0.0.51:8080')
  await expect(row).toContainText('HTTPS to the target')
  await expect(row).toContainText('edited.acme.test')
  await expect(row).toContainText('E2E Edited, twice')
  // The name that policies use stayed, and only Advanced shows it.
  await expect(page.getByText('e2e-edit', { exact: true })).toHaveCount(0)
  await page.goto(`${as.admin}/#/orgs/acme/policies/admin-panel`)
  await page.getByText('Show how policies name your services').click()
  await expect(page.getByText('Resource::"e2e-edit"')).toBeVisible()
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/names.png', fullPage: true })
  await page.goto(`${as.admin}/#/orgs/acme/audit`)
  await expect(page.getByRole('row').filter({ hasText: 'resource.update' }).first()).toContainText('E2E Edited, twice')
  await page.goto(`${as.admin}/#/orgs/acme/resources`)

  // A second service with the same name gets its own address by itself.
  await page.getByRole('link', { name: 'Publish a service' }).click()
  await page.getByLabel('Name', { exact: true }).fill('Edited')
  await expect(page.getByLabel('Public address')).toHaveValue('edited-2')
  await page.goto(`${as.admin}/#/orgs/acme/resources`)

  await row.getByRole('button', { name: 'Delete E2E Edited, twice' }).click()
  await page.getByRole('button', { name: 'Delete resource' }).click()
  await expect(row).toHaveCount(0)
})

test('Advanced is about who can open it; connection settings have their own place', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/publish`)
  const settings = page.getByRole('button', { name: /^Connection settings/ })
  const access = page.getByRole('region', { name: 'Who can open it' })
  await expect(settings).toHaveAttribute('aria-expanded', 'false')
  await expect(settings).toContainText('Up to 6,000 requests a minute per visitor. Reuses connections.')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/publish.png', fullPage: true })
  await access.getByRole('button', { name: 'Advanced', exact: true }).click()
  await expect(access.getByLabel('Service tokens')).toBeVisible()
  await expect(page.getByLabel('Limit per visitor')).toHaveCount(0)
  await expect(page.getByLabel('Reuse connections')).toHaveCount(0)
  await access.getByRole('button', { name: 'Simple', exact: true }).click()

  await page.getByLabel('Address inside your network').fill('https://10.0.0.60')
  await page.getByLabel('Name', { exact: true }).fill('E2E Connection')
  await settings.click()
  await page.getByLabel('Reuse connections').uncheck()
  await page.getByLabel('Limit per visitor').click()
  await page.getByRole('option', { name: /^Strict/ }).click()
  await page.getByLabel('Server name (optional)').fill('app.local')
  if (process.env.ST_E2E_SHOTS) await page.screenshot({ path: process.env.ST_E2E_SHOTS + '/publish-open.png', fullPage: true })
  // Closed again it says what is set, and that is what gets saved.
  await settings.click()
  await expect(settings).toContainText('Up to 600 requests a minute per visitor. Does not reuse connections. Server name app.local.')
  await page.getByRole('button', { name: 'Publish', exact: true }).click()
  await page.getByRole('link', { name: 'See all services' }).click()
  await page.getByRole('button', { name: 'Edit E2E Connection' }).click()
  await expect(settings).toHaveAttribute('aria-expanded', 'true')
  await expect(page.getByLabel('Limit per visitor')).toContainText('Strict: 600 requests a minute')
  await expect(page.getByLabel('Reuse connections')).not.toBeChecked()
  await expect(page.getByLabel('Server name (optional)')).toHaveValue('app.local')
  await page.getByRole('button', { name: 'Cancel' }).click()
  await page.getByRole('button', { name: 'Delete E2E Connection' }).click()
  await page.getByRole('button', { name: 'Delete resource' }).click()
  await expect(page.getByRole('row').filter({ hasText: 'E2E Connection' })).toHaveCount(0)

  // A service without a browser has only the limit, counted in connections.
  await page.goto(`${as.admin}/#/orgs/acme/publish`)
  await page.getByRole('radio', { name: /^SSH/ }).check()
  await expect(settings).toHaveText('Connection settingsUp to 6,000 connections a minute per visitor.')
})

test('simple access: sign-in, people and addresses, kept apart from what Advanced holds', async ({ page }) => {
  await page.goto(`${as.admin}/#/orgs/acme/policies`)
  await expect(page.getByText('2 policies also apply')).toBeVisible()
  const wiki = page.getByRole('listitem').filter({ hasText: 'wiki.acme.test' })
  await expect(wiki).toContainText('Everyone who signs in')
  await wiki.getByRole('button', { name: 'Change who can open wiki' }).click()
  await page.getByRole('radio', { name: 'Only these people' }).check()
  await page.getByLabel('People', { exact: true }).fill('ana@acme.test, acme.test')
  await page.getByLabel('Only allow certain addresses').check()
  await page.getByRole('button', { name: /^Add mine: / }).click()
  await expect(page.getByLabel('IP addresses')).toHaveValue(/^(127\.0\.0\.1|::\/64)$/)
  await page.getByLabel('IP addresses').fill('203.0.113.7')
  await page.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(wiki).toContainText('Ana@acme.test, anyone at acme.test')
  await expect(wiki).toContainText('From 203.0.113.7')
  // The dry run agrees: sign-in alone is no longer enough.
  const tryFrom = async (ip: string) =>
    (await page.request.post(`${as.admin}/api/v1/orgs/acme/policies/test`, { headers: { 'X-St-Console': '1' }, data: { resource: 'wiki', email: 'ana@acme.test', ip } })).json()
  expect((await tryFrom('203.0.113.7')).allowed).toBe(true)
  expect((await tryFrom('203.0.113.8')).allowed).toBe(false)
  // Turning both off restores what it was.
  await wiki.getByRole('button', { name: 'Change who can open wiki' }).click()
  await page.getByRole('radio', { name: 'Everyone in acme' }).check()
  await page.getByLabel('Only allow certain addresses').uncheck()
  await page.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(wiki).toContainText('From any address')

  // A service with groups and tokens opens with them, and saving in Simple
  // keeps them.
  await page.goto(`${as.admin}/#/orgs/acme/resources`)
  await page.getByRole('button', { name: 'Edit grafana' }).click()
  await expect(page.getByLabel('Reuse connections')).not.toBeChecked() // it was made without
  await expect(page.getByLabel('Groups', { exact: true })).toHaveValue('ops')
  await page.getByRole('button', { name: 'Simple', exact: true }).click()
  await expect(page.getByText('Also lets in groups ops and service tokens uptime-monitor.')).toBeVisible()
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByRole('row').filter({ hasText: 'grafana.acme.test' })).toContainText('Group ops, and tokens uptime-monitor')

  // The choice of Advanced stays, and leads to the policies.
  await page.goto(`${as.admin}/#/orgs/acme/policies`)
  await page.getByRole('button', { name: 'See them in Advanced' }).click()
  await expect(page.getByRole('link', { name: /contractors-read-only/ })).toBeVisible()
  await page.reload()
  await expect(page.getByRole('link', { name: 'New policy' })).toBeVisible()
  await page.getByRole('button', { name: 'Simple', exact: true }).click()
  await expect(page.getByRole('link', { name: 'New policy' })).toHaveCount(0)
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
  await page.getByLabel('Type').click()
  await expect(page.getByRole('option')).toHaveText(['Microsoft Teams', 'Slack', 'Webhook', 'Email'])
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
  await expect(page.getByText('How it works, 1 of 2')).toBeVisible()
  await expect(page.getByText('wiki.acme.test')).toBeVisible()
  for (let i = 0; i < 1; i++) {
    await expect(page.getByText('This server has an edge built in')).toHaveCount(0)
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
