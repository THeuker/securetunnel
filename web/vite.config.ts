/// <reference types="vitest/config" />
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

// The console is built into internal/controlplane/web and committed, so
// "go build" works without Node. The Go tests compare SOURCE_HASH with the
// sources (see internal/controlplane/console_test.go): change the console
// and forget to rebuild, and the tests say so.
const out = resolve(__dirname, '../internal/controlplane/web')
const hashed = ['index.html', 'package.json', 'package-lock.json', 'vite.config.ts', 'tsconfig.json', 'src']

function files(path: string): string[] {
  if (!statSync(path).isDirectory()) return [path]
  return readdirSync(path).flatMap((n) => files(join(path, n)))
}

// sourceHash must match sourceHash in console_test.go: SHA-256 over each
// file's slash path and content with CRLF turned into LF, sorted by path.
export function sourceHash(root: string): string {
  const h = createHash('sha256')
  const all = hashed.flatMap((p) => files(join(root, p))).map((f) => relative(root, f).split('\\').join('/')).sort()
  for (const rel of all) {
    const body = readFileSync(join(root, rel)).toString('latin1').replaceAll('\r\n', '\n')
    h.update(rel + '\n')
    h.update(Buffer.from(body, 'latin1'))
    h.update('\n')
  }
  return h.digest('hex')
}

const stamp = (): Plugin => ({
  name: 'source-hash',
  apply: 'build',
  closeBundle() {
    writeFileSync(join(out, 'SOURCE_HASH'), sourceHash(__dirname) + '\n')
  },
})

export default defineConfig({
  plugins: [react(), tailwindcss(), stamp()],
  resolve: { alias: { '@': resolve(__dirname, 'src') } },
  build: {
    outDir: out,
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    modulePreload: { polyfill: false },
  },
  // Unit tests only; the browser tests in e2e/ run with Playwright.
  test: { include: ['src/**/*.test.{ts,tsx}'] },
  // For development: "npm run dev" with the console preview running
  // (ST_CONSOLE_PREVIEW=8700, see the README) proxies the API to it.
  server: {
    port: 5173,
    proxy: {
      '/api': { target: 'http://127.0.0.1:8700', changeOrigin: true },
      '/logout': { target: 'http://127.0.0.1:8700', changeOrigin: true },
    },
  },
})
