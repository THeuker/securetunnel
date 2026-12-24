import { Link } from 'react-router'
import { Check } from 'lucide-react'
import type { Checklist as State } from '@/api/types.gen'
import { Button } from '@/components/ui/button'
import { api, can, enc, isStaff, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'
import { cn } from '@/lib/utils'

// Checklist shows the first steps on a new server. Each one completes when
// the thing itself exists, however it was made.
export function Checklist() {
  const { me, settings } = useSession()
  const admin = isStaff(me) && can(me, 'admin')
  const org = settings.instance?.org
  const q = useGet<State>(admin && org ? '/checklist' : null, { refetchInterval: 15_000 })
  const dismiss = useChange(() => api('PATCH', '/instance', { checklist: false }), ['/checklist'])
  const c = q.data
  if (!c || c.dismissed || !org) return null
  const type = settings.instance.type
  const base = `/orgs/${enc(org)}`
  const steps = [
    { done: c.network, title: 'Connect a network', text: 'Add a site and run a connector there.', to: `${base}/sites` },
    { done: c.app, title: 'Publish your first app', text: 'Give it an address and point it at the target.', to: `${base}/resources` },
    { done: c.user, title: 'Open it and sign in', text: 'Check that the right people get in, and others do not.', to: `${base}/resources` },
    { done: c.notifications, title: 'Get a message when something breaks', text: 'By email, Slack, Teams or a webhook.', to: '/provider/notifications' },
    ...(type === 'solo' ? [] : [{ done: c.staff, title: 'Add a colleague', text: 'So you are not the only one with access.', to: '/provider/staff' }]),
    ...(type === 'msp' ? [{ done: c.customer, title: 'Add your first customer', text: 'With its own apps, sign-in and admins.', to: '/orgs' }] : []),
  ]
  const done = steps.filter((s) => s.done).length
  const next = steps.find((s) => !s.done)
  return (
    <section aria-label="Getting started" className="mb-10 rounded-lg border bg-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">{next ? 'Getting started' : 'You are all set'}</h2>
        <div className="flex items-center gap-3 text-sm text-muted-foreground">
          <span>
            {done} of {steps.length} done
          </span>
          <Button variant="ghost" size="sm" disabled={dismiss.isPending} onClick={() => dismiss.mutate(undefined)}>
            Hide
          </Button>
        </div>
      </div>
      <ol className="mt-4 grid gap-x-8 gap-y-4 sm:grid-cols-2">
        {steps.map((s) => (
          <li key={s.title} className="flex items-start gap-3">
            <span
              className={cn(
                'mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full border border-input',
                s.done && 'border-primary bg-primary text-primary-foreground',
                s === next && 'border-2 border-primary',
              )}
            >
              {s.done && <Check aria-hidden className="size-3" />}
            </span>
            <span className="min-w-0 text-sm">
              {s.done ? <span className="text-muted-foreground">{s.title}</span> : (
                <Link to={s.to} className="font-medium underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none">
                  {s.title}
                </Link>
              )}
              <span className="sr-only">{s.done ? ' (done)' : ''}</span>
              {!s.done && <span className="block text-muted-foreground">{s.text}</span>}
            </span>
          </li>
        ))}
      </ol>
    </section>
  )
}
