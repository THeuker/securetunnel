import '@/lib/nonce'
import '@/index.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClientProvider } from '@tanstack/react-query'
import type { Settings, Whoami } from '@/api/types.gen'
import { App } from '@/App'
import { api, queryClient, setSignedOutHandler } from '@/lib/api'
import { SessionContext } from '@/lib/session'

// Follow the system's light or dark setting.
const dark = window.matchMedia('(prefers-color-scheme: dark)')
const applyTheme = () => document.documentElement.classList.toggle('dark', dark.matches)
applyTheme()
dark.addEventListener('change', applyTheme)

const signin = document.getElementById('signin')!
const root = document.getElementById('root')!

function signedOut() {
  root.hidden = true
  signin.hidden = false
}
setSignedOutHandler(signedOut)

async function start() {
  let me: Whoami
  let settings: Settings
  try {
    ;[me, settings] = await Promise.all([api<Whoami>('GET', '/me'), api<Settings>('GET', '/settings').catch(() => ({}) as Settings)])
  } catch {
    signedOut()
    return
  }
  signin.hidden = true
  root.hidden = false
  createRoot(root).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <SessionContext.Provider value={{ me, settings }}>
          <App />
        </SessionContext.Provider>
      </QueryClientProvider>
    </StrictMode>,
  )
}

void start()
