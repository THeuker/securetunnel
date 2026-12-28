import { defineConfig } from '@playwright/test'

// The browser tests run the built console against the Go preview server
// (internal/e2e/preview_test.go), which seeds two organizations and signs in
// as provider staff on PORT, an organization admin on PORT+1 and a viewer
// on PORT+2; PORT+3 is signed out; PORT+4 to
// PORT+6 are new instances to set up; PORT+7 has the emails that were sent
// and PORT+8 is the edge itself. They use the Edge or Chrome already installed: set
// ST_E2E_BROWSER=chrome for Chrome. Run "npm run build" first.
const port = Number(process.env.ST_E2E_PORT ?? 8710)

export default defineConfig({
  testDir: 'e2e',
  fullyParallel: false,
  workers: 1,
  timeout: 30_000,
  reporter: process.env.CI ? 'github' : 'list',
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    channel: process.env.ST_E2E_BROWSER ?? 'msedge',
    trace: 'retain-on-failure',
  },
  webServer: {
    command: 'go test ./internal/e2e -run ConsolePreview -count=1 -timeout 0',
    cwd: '..',
    env: { ST_CONSOLE_PREVIEW: String(port), ST_CONSOLE_PREVIEW_FOR: '20m' },
    url: `http://127.0.0.1:${port + 6}/setup`,
    timeout: 180_000,
    reuseExistingServer: !process.env.CI,
  },
})
