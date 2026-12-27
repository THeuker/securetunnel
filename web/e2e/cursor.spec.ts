import type { Page } from '@playwright/test'
import { as, expect, test } from './fixture'

// Lists what can be clicked but does not show the pointer.
const withoutPointer = (page: Page) =>
  page.evaluate(() => {
    const clickable =
      'a[href], button, summary, select, input[type=checkbox], input[type=radio], label:has([type=radio], [role=checkbox]), label, [role=button], [role=tab], [role=option], [role^=menuitem], [role=combobox]:not(input)'
    return [...document.querySelectorAll<HTMLElement>(clickable)]
      // The label of a text field is only text.
      .filter((e) => !(e instanceof HTMLLabelElement) || e.control?.matches('[type=radio], [type=checkbox], [role=checkbox]'))
      .filter((e) => e.checkVisibility() && !e.matches(':disabled, [data-disabled], [aria-disabled=true], label:has(:disabled), :disabled ~ label'))
      .filter((e) => getComputedStyle(e).cursor !== 'pointer')
      .map((e) => `${location.pathname}${location.hash} <${e.tagName.toLowerCase()}> ${e.textContent?.trim().slice(0, 40) || e.id}`)
  })

test('everything clickable shows the pointer', async ({ page }) => {
  const org = ['resources', 'resources/wiki', 'publish', 'sites', 'alerts', 'domains', 'policies', 'policies/admin-panel', 'users', 'service-tokens', 'sign-in', 'notifications', 'admins', 'tokens', 'audit']
  const provider = ['edges', 'alerts', 'notifications', 'staff', 'tokens', 'sign-in', 'general', 'audit']
  for (const p of ['/', ...org.map((t) => `/orgs/acme/${t}`), ...provider.map((t) => `/provider/${t}`)]) {
    await page.goto(`${as.staff}/#${p}`)
    await expect(page.locator('main h1, main h2').first()).toBeVisible()
    await page.waitForLoadState('networkidle')
    expect(await withoutPointer(page)).toEqual([])
  }
  // Menus, lists and dialogs exist only while they are open.
  await page.goto(`${as.staff}/#/provider/general`)
  await page.getByRole('combobox', { name: 'Used for' }).click()
  await expect(page.getByRole('option').first()).toBeVisible()
  expect(await withoutPointer(page)).toEqual([])
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Reset this server' }).click()
  await expect(page.getByRole('alertdialog')).toBeVisible()
  expect(await withoutPointer(page)).toEqual([])
  await expect(page.getByText('Keep a copy on the server')).toHaveCSS('cursor', 'pointer')
  await page.keyboard.press('Escape')
  await page.locator('header').getByRole('button').last().click()
  await expect(page.getByRole('menuitem').first()).toBeVisible()
  expect(await withoutPointer(page)).toEqual([])
  for (const u of [as.signedOut + '/', as.signedOut + '/setup']) {
    await page.goto(u)
    await expect(page.getByRole('heading').first()).toBeVisible()
    expect(await withoutPointer(page)).toEqual([])
  }
  // A text field still shows that you can type in it.
  await page.goto(as.signedOut + '/')
  await expect(page.getByLabel('Organization')).toHaveCSS('cursor', 'text')
})
