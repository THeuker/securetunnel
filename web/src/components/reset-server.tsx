import { useEffect, useState } from 'react'
import { Loader2 } from 'lucide-react'
import type { ResetRequest, ResetResult, SetupState } from '@/api/types.gen'
import { Confirm } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { api, request, setSignedOutHandler } from '@/lib/api'
import { useSession } from '@/lib/session'

// ResetServer takes the server back to its first start.
export function ResetServer() {
  const { settings, onReset } = useSession()
  const [keep, setKeep] = useState(true)
  const host = settings.console_url ? new URL(settings.console_url).hostname : ''
  return (
    <section className="mt-10 border-t pt-8">
      <h3 className="font-semibold">Reset this server</h3>
      <p className="mt-1 max-w-prose text-sm text-muted-foreground">Erase everything and start over with setup, as after installing SecureTunnel. The domain and its certificates stay.</p>
      <Confirm
        title="Reset this server?"
        description={
          <span className="grid gap-2">
            <span>This erases every organization, connector, service, user, admin and setting, and the audit log. Everyone is signed out, you too.</span>
            <span>Published services stop at once. Connectors and other edges have to be enrolled again.</span>
          </span>
        }
        extra={
          <div className="flex items-start gap-3">
            <Checkbox id="reset-keep" checked={keep} onCheckedChange={(v) => setKeep(v === true)} aria-describedby="reset-keep-help" className="mt-0.5" />
            <div className="text-sm">
              <label htmlFor="reset-keep" className="font-medium">
                Keep a copy on the server
              </label>
              <p id="reset-keep-help" className={keep ? 'text-muted-foreground' : 'text-destructive'}>
                {keep ? 'You can undo the reset with it. It holds all data and secrets.' : 'The reset cannot be undone. Copies from earlier resets are deleted too.'}
              </p>
            </div>
          </div>
        }
        confirm="Erase and reset"
        typed={host}
        onConfirm={async () => {
          const r = await api<ResetResult>('POST', '/reset', { confirm: host, keep_copy: keep } satisfies ResetRequest)
          // The session is about to end, on purpose.
          setSignedOutHandler(() => {})
          onReset('/setup' + new URL(r.setup_url).hash)
        }}
      >
        <Button variant="outline" className="mt-4 text-destructive hover:text-destructive">
          Reset this server
        </Button>
      </Confirm>
    </section>
  )
}

// Resetting waits for the server to come back empty, then opens setup.
export function Resetting({ to }: { to: string }) {
  const [slow, setSlow] = useState(false)
  useEffect(() => {
    document.title = 'Resetting - SecureTunnel'
    let timer = 0
    const started = Date.now()
    const look = async () => {
      const s = await request<SetupState>('GET', '/setup/api/state').catch(() => null)
      if (s?.needed) return location.assign(to)
      if (Date.now() - started > 60_000) setSlow(true)
      timer = window.setTimeout(look, 1000)
    }
    timer = window.setTimeout(look, 1000)
    return () => window.clearTimeout(timer)
  }, [to])
  return (
    <main className="mx-auto max-w-xl px-4 py-24 sm:px-6">
      <h1 className="text-3xl font-semibold tracking-tight">Resetting the server</h1>
      <p role="status" className="mt-4 flex items-center gap-3 text-muted-foreground">
        <Loader2 aria-hidden className="size-4 shrink-0 animate-spin" />
        Everything is erased and the server starts again. Setup opens by itself in a moment.
      </p>
      {slow && (
        <p className="mt-6 text-sm">
          This takes longer than usual. Look at the server’s log. Once it runs again, a new setup link comes from <span className="font-mono text-[0.8125rem]">st server setup-link</span>.
        </p>
      )}
    </main>
  )
}
