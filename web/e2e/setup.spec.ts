import type { Page } from '@playwright/test'
import { as, expect, fresh, test } from './fixture'

interface Link {
  link: string
  issuer: string
  client: string
  secret: string
  target: string
  secure: string
  old: string
}

const newLink = async (page: Page, base: string): Promise<Link> => (await page.request.get(base + '/preview/link')).json()

async function answer(page: Page, type: string, name: string) {
  await expect(page.getByRole('heading', { name: 'Who is this for?' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Continue' })).toBeDisabled()
  await page.getByRole('radio', { name: type }).check()
  await page.getByLabel(/^(Company name|Name)$/).fill(name)
  await page.getByRole('button', { name: 'Continue' }).click()
}

async function connect(page: Page, l: Link) {
  await page.getByRole('radio', { name: 'Another provider' }).check()
  await expect(page.getByRole('listitem').filter({ hasText: /\/callback/ }).first()).toBeVisible()
  await page.getByLabel('Issuer URL').fill(l.issuer)
  await page.getByLabel('Client ID').fill(l.client)
  await page.getByLabel('Client secret').fill(l.secret)
  await page.getByRole('button', { name: 'Continue to sign in' }).click()
}

test('just me: from the link to a console without organizations', async ({ page }) => {
  await page.goto(fresh.solo + '/')
  await expect(page).toHaveURL(/\/setup$/)
  await expect(page.getByRole('heading', { name: 'Open your setup link' })).toBeVisible()

  const l = await newLink(page, fresh.solo)
  await page.goto(fresh.solo + l.link)
  await page.reload()
  // The token leaves the address bar, and the session survives a reload.
  await expect(page).toHaveURL(/\/setup$/)
  await answer(page, 'Just me', 'Home Lab')
  await expect(page.getByText('Step 2 of 2')).toBeVisible()

  // Coming back later goes on where it stopped.
  await page.reload()
  await expect(page.getByRole('heading', { name: 'How do people sign in?' })).toBeVisible()
  await connect(page, { ...l, issuer: 'https://127.0.0.1:1' })
  await expect(page.getByRole('alert')).toBeVisible()
  // Saved settings lead straight to signing in, and from there here.
  await connect(page, l)

  await expect(page.getByRole('heading', { name: 'How people reach your services' })).toBeVisible()
  await expect(page.getByText('wiki.home-lab.test')).toBeVisible()
  await expect(page.getByText('How it works, 1 of 2')).toBeVisible()
  await expect(page.getByText('takes care of HTTPS and asks them to authenticate. You decide who gets in.')).toBeVisible()
  await page.getByRole('button', { name: 'Next' }).click()
  await page.getByRole('button', { name: 'Publish your first service' }).click()

  // One command connects the network, and the page notices by itself.
  await expect(page).toHaveURL(/#\/orgs\/home-lab\/publish$/)
  await expect(page.getByRole('heading', { name: 'Connect your network' })).toBeVisible()
  await expect(page.getByLabel('Where is it?')).toHaveValue('home')
  await page.getByRole('button', { name: 'Get the command' }).click()
  const command = await page.getByText(/^docker run -d --name st-home-connector /).innerText()
  await expect(page.getByText('Waiting for connector')).toBeVisible()
  const form = { token: /ST_ENROLL_TOKEN=(\S+)/.exec(command)![1], pin: /-ca-sha256 (\S+)/.exec(command)![1] }
  expect((await page.request.post(fresh.solo + '/preview/connector', { form })).status()).toBe(200)
  await expect(page.getByRole('heading', { name: 'What do you want to publish?' })).toBeVisible()
  await expect(page.getByText('home is connected.')).toBeVisible()

  // A device with a self-signed certificate, given without its https://.
  await page.getByLabel('Address inside your network').fill(l.secure)
  await expect(page.getByText('this means the container itself')).toBeVisible()
  await page.getByLabel('Name', { exact: true }).fill('My NAS')
  await expect(page.getByText('Opens at my-nas.home-lab.test')).toBeVisible()
  await page.getByRole('button', { name: 'Publish', exact: true }).click()
  await expect(page.getByText('It wants HTTPS')).toBeVisible()
  await page.getByRole('button', { name: 'Use HTTPS' }).click()
  await expect(page.getByText('its certificate is not trusted')).toBeVisible()
  await page.getByRole('button', { name: 'Accept its certificate' }).click()
  await expect(page.getByText('My NAS is working')).toBeVisible()
  await expect(page.getByRole('link', { name: /my-nas\.home-lab\.test/ })).toHaveAttribute('href', 'https://my-nas.home-lab.test')

  // An old device: the connection to it fails, not the way to it.
  await page.getByRole('button', { name: 'Publish another' }).click()
  await page.getByLabel('Address inside your network').fill('https://' + l.old)
  await page.getByLabel('Name', { exact: true }).fill('Old switch')
  await page.getByRole('button', { name: 'Publish', exact: true }).click()
  await expect(page.getByText('The connector reaches it, but the secure connection fails')).toBeVisible()
  await page.getByRole('button', { name: 'Change the settings' }).click()
  await page.getByLabel('Server name (optional)').fill('not a name')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByText('must be a name such as nas.local')).toBeVisible()
  await page.getByLabel('Server name (optional)').fill('switch.local')
  await expect(page.getByLabel('Limit per visitor')).toContainText('Normal: 6,000 requests a minute')
  await page.getByLabel('Limit per visitor').click()
  await page.getByRole('option', { name: 'No limit' }).click()
  await expect(page.getByLabel('Reuse connections')).toBeChecked()
  await page.getByLabel('Reuse connections').click()
  await page.getByRole('button', { name: 'Save changes' }).click()
  await page.getByRole('button', { name: 'Allow older encryption' }).click()
  await expect(page.getByText('Old switch is working')).toBeVisible()

  // The next one starts at the service itself.
  await page.getByRole('button', { name: 'Publish another' }).click()
  await page.getByLabel('Address inside your network').fill(l.target)
  await page.getByLabel('Name', { exact: true }).fill('Wiki')
  await page.getByRole('button', { name: 'Publish', exact: true }).click()
  await expect(page.getByText('Wiki is working')).toBeVisible()
  await page.getByRole('link', { name: 'See all services' }).click()
  await expect(page.getByRole('cell', { name: 'My NAS', exact: true })).toBeVisible()

  // New services reuse connections, and it stays off where it was turned off.
  for (const [name, on] of [['Wiki', true], ['Old switch', false]] as const) {
    await page.getByRole('button', { name: `Edit ${name}` }).click()
    await expect(page.getByLabel('Reuse connections')).toBeChecked({ checked: on })
    await page.getByRole('button', { name: 'Cancel' }).click()
  }

  const list = page.getByRole('region', { name: 'Getting started' })
  await expect(list.getByText('Publish your first service (done)')).toBeVisible()
  await expect(list.getByText('Add your first customer')).toHaveCount(0)
  const sections = page.getByRole('navigation', { name: 'Sections' })
  await expect(sections.getByRole('link')).toHaveText(['Network', 'Settings'])

  // The tour does not come back; the account type can change.
  await page.reload()
  await expect(list).toBeVisible()
  await sections.getByRole('link', { name: 'Settings' }).click()
  await page.getByRole('link', { name: 'General' }).click()
  await page.getByLabel('Used for').click()
  await page.getByRole('option', { name: 'My customers' }).click()
  await page.getByRole('button', { name: 'Save' }).click()
  await expect(sections.getByRole('link')).toHaveText(['Organizations', 'Provider'])
  await page.getByRole('button', { name: 'Hide the checklist' }).click()
  await expect(page.getByRole('button', { name: 'Show the checklist' })).toBeVisible()
  await sections.getByRole('link', { name: 'Organizations' }).click()
  await expect(page.getByRole('link', { name: 'Home Lab' })).toBeVisible()
  await expect(list).toHaveCount(0)
})

test('my company: steps for each provider, and a link that repairs sign-in', async ({ page, browser }) => {
  const l = await newLink(page, fresh.company)
  await page.goto(fresh.company + l.link)
  await answer(page, 'My company', 'Acme')
  await page.getByRole('radio', { name: 'Microsoft' }).check()
  // The steps of the pilot guide, with this server's own addresses.
  await expect(page.getByRole('heading', { name: 'Register an app in Microsoft Entra' })).toBeVisible()
  await expect(page.getByText('App registrations, New registration')).toBeVisible()
  await expect(page.getByRole('listitem').filter({ hasText: /^Redirect URI: platform Web/ })).toContainText(/https:\/\/console\.test\S*\/callback/)
  await expect(page.getByRole('listitem').filter({ hasText: /^Under Authentication/ })).toContainText('/auth/callback')
  await expect(page.getByText('Azure Cloud Shell')).toHaveCount(0)
  await expect(page.getByLabel('Application (client) ID')).toBeVisible()
  await expect(page.getByLabel('Directory (tenant) ID')).toBeVisible()
  await expect(page.getByLabel('Client secret')).toBeVisible()
  await page.getByRole('radio', { name: 'Google' }).check()
  await expect(page.getByText('With External, any Google account can sign in')).toBeVisible()
  await connect(page, l)
  await page.getByRole('button', { name: 'Skip' }).click()
  await expect(page.getByRole('region', { name: 'Getting started' }).getByText('0 of 5 done')).toBeVisible()
  await expect(page).toHaveURL(/#\/orgs\/acme\/resources$/)

  // The used link does nothing in another browser.
  const other = await (await browser.newContext()).newPage()
  const l2 = await newLink(page, fresh.company)
  await other.goto(fresh.company + l.link)
  await expect(other.getByRole('alert')).toContainText('expired or was used already')
  await expect(other.getByRole('heading', { name: 'This server is set up' })).toBeVisible()
  await other.close()

  await page.goto(fresh.company + l2.link)
  await expect(page.getByRole('heading', { name: 'Repair staff sign-in' })).toBeVisible()
  await connect(page, l2)
  await expect(page).toHaveURL(/#\/orgs\/acme\/resources$/)
})

test('my customers: an own organization next to the customers', async ({ page }) => {
  const l = await newLink(page, fresh.msp)
  await page.goto(fresh.msp + l.link)
  // "console" would take the console's own address.
  await answer(page, 'My customers', 'Console')
  await expect(page.getByRole('alert')).toContainText("taken by this server's own address")
  await page.getByLabel('Company name').fill('iAUTOMATION')
  await expect(page.getByLabel('Short name')).toHaveValue('iautomation')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.route('**/setup/login', (r) => r.fulfill({ status: 302, headers: { location: '/setup?problem=rejected' } }))
  await connect(page, l)
  await expect(page.getByRole('alert')).toContainText('client secret')
  await page.unroute('**/setup/login')
  await page.getByRole('link', { name: 'Sign in with your provider' }).click()
  await expect(page.getByText('How it works, 1 of 3')).toBeVisible()
  for (let i = 0; i < 2; i++) await page.getByRole('button', { name: 'Next' }).click()
  await expect(page.getByRole('heading', { name: 'Every customer has an organization' })).toBeVisible()
  await page.getByRole('button', { name: 'Publish your first service' }).click()
  await expect(page).toHaveURL(/#\/orgs\/iautomation\/publish$/)
  await expect(page.getByLabel('Where is it?')).toHaveValue('office')
  await page.getByRole('link', { name: 'Organizations' }).click()

  await expect(page.getByRole('heading', { name: 'Organizations' })).toBeVisible()
  const list = page.getByRole('region', { name: 'Getting started' })
  await expect(list.getByText('0 of 6 done')).toBeVisible()
  await page.getByRole('link', { name: 'iAUTOMATION' }).click()
  await page.getByRole('link', { name: 'Sign-in', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'This organization uses staff sign-in' })).toBeVisible()

  // Items complete from what exists.
  await page.goto(fresh.msp + '/#/orgs')
  await page.getByRole('button', { name: 'New organization' }).click()
  await page.getByLabel('Display name').fill('Globex')
  await page.getByRole('button', { name: 'Create organization' }).click()
  await expect(page.getByRole('heading', { name: 'Globex' })).toBeVisible()
  await page.getByRole('link', { name: 'Organizations' }).click()
  await page.reload()
  await expect(list.getByText('1 of 6 done')).toBeVisible()
})

test('a server that is set up says so', async ({ page }) => {
  await page.goto(as.signedOut + '/setup')
  await expect(page.getByRole('heading', { name: 'This server is set up' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Go to sign-in' })).toBeVisible()
})

test('setup fits a phone', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 740 })
  await page.goto(as.signedOut + '/setup')
  await expect(page.getByRole('heading', { name: 'This server is set up' })).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375)
})

test('a reset leads back to setup', async ({ page }) => {
  // The company of the test above.
  const l = await newLink(page, fresh.company)
  // It asks for this server's name, and setup opens
  // by itself on a server that remembers nothing.
  await page.goto(fresh.company + '/#/provider/general')
  await page.getByRole('button', { name: 'Reset this server' }).click()
  const dialog = page.getByRole('alertdialog')
  await expect(dialog.getByText('You can undo the reset with it.')).toBeVisible()
  await dialog.getByLabel('Keep a copy on the server').uncheck()
  await expect(dialog.getByText('The reset cannot be undone.')).toBeVisible()
  await dialog.getByLabel('Keep a copy on the server').check()
  const erase = dialog.getByRole('button', { name: 'Erase and reset' })
  await expect(erase).toBeDisabled()
  await dialog.getByLabel('Type console.test to confirm').fill('console.test')
  await erase.click()
  await expect(page.getByRole('heading', { name: 'Resetting the server' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Who is this for?' })).toBeVisible({ timeout: 20_000 })
  await answer(page, 'Just me', 'Second Life')
  await connect(page, l)
  await expect(page.getByRole('heading', { name: 'How people reach your services' })).toBeVisible()
  await expect(page.getByText('wiki.second-life.test')).toBeVisible()
})
