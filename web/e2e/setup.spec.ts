import type { Page } from '@playwright/test'
import { as, expect, fresh, test } from './fixture'

interface Link {
  link: string
  issuer: string
  client: string
  secret: string
}

const newLink = async (page: Page, base: string): Promise<Link> => (await page.request.get(base + '/preview/link')).json()

async function answer(page: Page, type: string, name: string, first: string) {
  await expect(page.getByRole('heading', { name: 'Who is this for?' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Continue' })).toBeDisabled()
  await page.getByRole('radio', { name: type }).check()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel(/^(Company name|Name)$/).fill(name)
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('radio', { name: first }).check()
  await page.getByRole('button', { name: 'Continue' }).click()
}

async function connect(page: Page, l: Link) {
  await page.getByRole('radio', { name: 'Another provider' }).check()
  await expect(page.getByRole('listitem').filter({ hasText: /\/callback/ }).first()).toBeVisible()
  await page.getByLabel('Issuer URL').fill(l.issuer)
  await page.getByLabel('Client ID').fill(l.client)
  await page.getByLabel('Client secret').fill(l.secret)
  await page.getByRole('button', { name: 'Check and continue' }).click()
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
  await answer(page, 'Just me', 'Home Lab', 'SSH or remote desktop')
  await expect(page.getByText('Step 4 of 5')).toBeVisible()

  // Coming back later goes on where it stopped.
  await page.reload()
  await expect(page.getByRole('heading', { name: 'How do people sign in?' })).toBeVisible()
  await connect(page, { ...l, issuer: 'https://127.0.0.1:1' })
  await expect(page.getByRole('alert')).toBeVisible()
  await connect(page, l)
  await page.getByRole('link', { name: 'Sign in with your provider' }).click()

  await expect(page.getByRole('heading', { name: 'How people reach your server' })).toBeVisible()
  await expect(page.getByText('ssh.home-lab.test')).toBeVisible()
  await expect(page.getByText('How it works, 1 of 6')).toBeVisible()
  for (let i = 0; i < 5; i++) await page.getByRole('button', { name: 'Next' }).click()
  await page.getByRole('button', { name: 'Go to the console' }).click()

  await expect(page).toHaveURL(/#\/orgs\/home-lab\/resources$/)
  const list = page.getByRole('region', { name: 'Getting started' })
  await expect(list.getByText('0 of 4 done')).toBeVisible()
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
  await answer(page, 'My company', 'Acme', 'A web app')
  await page.getByRole('radio', { name: 'Microsoft' }).check()
  await expect(page.getByRole('heading', { name: 'In the Entra admin center' })).toBeVisible()
  await expect(page.getByLabel('Directory (tenant) ID')).toBeVisible()
  await page.getByRole('radio', { name: 'Google' }).check()
  await expect(page.getByText('With External, any Google account can sign in')).toBeVisible()
  await connect(page, l)
  await page.getByRole('link', { name: 'Sign in with your provider' }).click()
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
  await page.getByRole('link', { name: 'Sign in with your provider' }).click()
  await expect(page).toHaveURL(/#\/orgs\/acme\/resources$/)
})

test('my customers: an own organization next to the customers', async ({ page }) => {
  const l = await newLink(page, fresh.msp)
  await page.goto(fresh.msp + l.link)
  // "console" would take the console's own address.
  await answer(page, 'My customers', 'Console', 'Not sure yet')
  await expect(page.getByRole('alert')).toContainText("taken by this server's own address")
  await page.getByLabel('Company name').fill('iAUTOMATION')
  await expect(page.getByLabel('Short name')).toHaveValue('iautomation')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Continue' }).click()
  await connect(page, l)
  await page.goto(fresh.msp + '/setup?problem=rejected')
  await expect(page.getByRole('alert')).toContainText('client secret')
  await page.getByRole('link', { name: 'Sign in with your provider' }).click()
  for (let i = 0; i < 4; i++) await page.getByRole('button', { name: 'Next' }).click()
  await expect(page.getByRole('heading', { name: 'Every customer has an organization' })).toBeVisible()
  await page.getByRole('button', { name: 'Skip' }).click()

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
