import { expect, test as base, type Page } from '@playwright/test'

export { expect }

const port = Number(process.env.ST_E2E_PORT ?? 8710)
export const as = { staff: `http://127.0.0.1:${port}`, admin: `http://127.0.0.1:${port + 1}`, viewer: `http://127.0.0.1:${port + 2}`, signedOut: `http://127.0.0.1:${port + 3}` }
// Services on the edge, in a browser that maps *.test to 127.0.0.1.
export const service = (host: string) => `https://${host}:${port + 8}`
export const mailbox = `http://127.0.0.1:${port + 7}`
export const fresh = { solo: `http://127.0.0.1:${port + 4}`, company: `http://127.0.0.1:${port + 5}`, msp: `http://127.0.0.1:${port + 6}` }

// Every test fails on a script error, a console error or a blocked
// Content-Security-Policy or Trusted Types action.
export const test = base.extend<{ page: Page }>({
  page: async ({ page }, use) => {
    const problems: string[] = []
    page.on('pageerror', (e) => problems.push('page error: ' + e.message))
    page.on('console', (m) => {
      // Signed out, the app's first look at /api/v1/me is answered 401.
      if (m.type() !== 'error' || (page.url().startsWith(as.signedOut) && m.text().includes('status of 401'))) return
      // An organization without an identity provider answers 404 for it.
      if (m.text().includes('status of 404') && m.location().url.endsWith('/identity-provider')) return
      // Setup tests make the server refuse things, and go away for a
      // moment to reset, on purpose.
      if (Object.values(fresh).some((u) => page.url().startsWith(u)) && /status of (40[013]|50[23])/.test(m.text())) return
      problems.push('console: ' + m.text())
    })
    await page.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`))
    })
    await use(page)
    expect(problems).toEqual([])
  },
})

