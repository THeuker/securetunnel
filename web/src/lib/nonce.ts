import { setNonce } from 'get-nonce'

// The server puts a one-time nonce for style elements in the page and in
// its Content-Security-Policy; Radix (scroll lock, select) and CodeMirror
// use it for the few style tags they add. Scripts never get a nonce.
export const cspNonce = document.querySelector<HTMLMetaElement>('meta[name="st-csp-nonce"]')?.content ?? ''

// Without a server, in development, the placeholder is still there. Look for
// all of it: a nonce is random and may start with underscores itself.
if (cspNonce && cspNonce !== '__ST_CSP_NONCE__') setNonce(cspNonce)

// Trusted Types: the page may not turn strings into HTML. The one exception
// is Radix Select, which sets a fixed stylesheet as innerHTML. This policy
// lets through text without a "<", which cannot create an element, and
// refuses everything else, including any script URL.
declare global {
  interface Window {
    trustedTypes?: { createPolicy(name: string, rules: { createHTML?: (s: string) => string }): unknown }
  }
}

window.trustedTypes?.createPolicy('default', {
  createHTML(s) {
    if (s.includes('<')) throw new TypeError('Trusted Types: HTML with markup is not allowed')
    return s
  },
})
