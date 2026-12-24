import '@/lib/nonce'
import '@/index.css'
import { StrictMode, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClientProvider } from '@tanstack/react-query'
import type { Settings, Whoami } from '@/api/types.gen'
import { App } from '@/App'
import { api, queryClient, setSignedOutHandler } from '@/lib/api'
import { Resetting } from '@/components/reset-server'
import { SessionContext } from '@/lib/session'
import { openSetup, Setup } from '@/setup'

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

function SignedIn({ me, initial }: { me: Whoami; initial: Settings }) {
  const [settings, setSettings] = useState(initial)
  const [reset, setReset] = useState('')
  if (reset) return <Resetting to={reset} />
  return (
    <QueryClientProvider client={queryClient}>
      <SessionContext.Provider value={{ me, settings, setSettings, onReset: setReset }}>
        <App />
      </SessionContext.Provider>
    </QueryClientProvider>
  )
}

async function start() {
  if (location.pathname === '/setup') {
    const { state, error } = await openSetup()
    root.hidden = false
    createRoot(root).render(
      <StrictMode>
        <Setup state={state} error={error} />
      </StrictMode>,
    )
    return
  }
  let me: Whoami
  let settings: Settings
  try {
    ;[me, settings] = await Promise.all([api<Whoami>('GET', '/me'), api<Settings>('GET', '/settings').catch(() => ({ instance: { type: 'msp' } }) as Settings)])
  } catch {
    signedOut()
    return
  }
  signin.hidden = true
  root.hidden = false
  createRoot(root).render(
    <StrictMode>
      <SignedIn me={me} initial={settings} />
    </StrictMode>,
  )
}

void start()
