import { useEffect, useRef, useState, type ReactNode } from 'react'
import { ArrowRight } from 'lucide-react'
import type { Resource, Whoami, Settings } from '@/api/types.gen'
import { Mono } from '@/components/common'
import { Button } from '@/components/ui/button'
import { can, enc, isStaff, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'
import { cn } from '@/lib/utils'

type Node = 'visitor' | 'edge' | 'connector' | 'app'

export interface Screen {
  title: string
  at: Node[]
  body: ReactNode
}

// tourScreens explains how a visitor reaches a service, in as few screens
// as it takes. Organization admins skip what the provider runs for them.
export function tourScreens(me: Whoami, settings: Settings): Screen[] {
  const staff = isStaff(me)
  const { type, org } = settings.instance ?? { type: 'msp' }
  const slug = me.org || org || 'acme'
  const address = `wiki.${slug}.${settings.default_domain ?? 'example.com'}`
  const screens: Screen[] = [
    {
      title: 'How people reach your services',
      at: ['visitor', 'edge'],
      body: (
        <>
          <p>
            Someone opens <Mono className="break-all">{address}</Mono>. The edge, a public server, takes care of HTTPS and asks them to sign in.
          </p>
          <p>{staff ? 'This server has an edge built in, so there is nothing to set up. You can add more later, for example in another country.' : 'Your provider runs the edges for you.'}</p>
        </>
      ),
    },
    {
      title: 'A connector sits in your network',
      at: ['connector', 'app'],
      body: (
        <>
          <p>It is a small program near your services, in Docker, on a server or on a NAS. It dials out to the edge, so your network needs no open ports, no VPN and no fixed address.</p>
          <p>It reaches the services you publish and nothing else. Each network is a site, with its own connectors.</p>
        </>
      ),
    },
    {
      title: 'You decide who gets in',
      at: ['visitor', 'edge'],
      body: (
        <>
          <p>A new service asks people to sign in, and lets in everyone in your organization. You can choose the people, and the addresses they may come from.</p>
          <p>Advanced adds groups, access for scripts, and policies such as office hours only.</p>
        </>
      ),
    },
  ]
  if (staff && type === 'msp')
    screens.push({
      title: 'Every customer has an organization',
      at: [],
      body: (
        <>
          <p>An organization has its own services, sign-in, rules and admins. Customers never see each other.</p>
          <p>Yours is one of them, for what you run yourself.</p>
        </>
      ),
    })
  return screens
}

const LABELS: Record<Node, string> = { visitor: 'Visitor', edge: 'Edge', connector: 'Connector', app: 'Service' }

// Route draws the path of a request, with the part being explained lit.
function Route({ at }: { at: Node[] }) {
  return (
    <ol aria-label="The path of a request" className="flex flex-wrap items-center gap-2 rounded-lg bg-muted p-5 sm:flex-nowrap sm:justify-between">
      {(Object.keys(LABELS) as Node[]).map((n, i) => (
        <li key={n} className="flex items-center gap-2 sm:flex-1 sm:last:flex-none">
          <span
            aria-current={at.includes(n) || undefined}
            className={cn('rounded-md border bg-card px-3 py-2 text-sm font-medium text-muted-foreground', at.includes(n) && 'border-primary bg-primary text-primary-foreground')}
          >
            {LABELS[n]}
          </span>
          {i < 3 && <ArrowRight aria-hidden className="size-4 shrink-0 text-muted-foreground sm:mx-auto" />}
        </li>
      ))}
    </ol>
  )
}

// Tour ends in the console or, for someone new whose organization has
// nothing published yet, at publishing the first service.
export function Tour({ onDone }: { onDone: (to?: string) => void }) {
  const { me, settings } = useSession()
  const org = me.org || settings.instance.org
  const resources = useGet<Resource[]>(me.tour && org && can(me, 'operator') ? `/orgs/${enc(org)}/resources` : null)
  const start = resources.data !== undefined && !resources.data?.length ? `/orgs/${enc(org!)}/publish` : undefined
  const screens = tourScreens(me, settings)
  const [i, setI] = useState(0)
  const heading = useRef<HTMLHeadingElement>(null)
  const s = screens[i]
  useEffect(() => {
    document.title = 'How it works - SecureTunnel console'
    heading.current?.focus()
  }, [i])
  const last = i === screens.length - 1
  return (
    <main className="mx-auto max-w-2xl px-4 py-12 sm:px-6">
      <p className="mb-6 text-sm text-muted-foreground">
        How it works, {i + 1} of {screens.length}
      </p>
      <Route at={s.at} />
      <div className="min-h-64 pt-8">
        <h1 ref={heading} tabIndex={-1} className="text-3xl font-semibold tracking-tight text-balance outline-none">
          {s.title}
        </h1>
        <div className="mt-4 space-y-3 text-muted-foreground">{s.body}</div>
      </div>
      <div className="mt-6 flex items-center justify-between gap-2">
        <div>
          {i > 0 && (
            <Button variant="ghost" onClick={() => setI(i - 1)}>
              Back
            </Button>
          )}
        </div>
        <div className="flex gap-2">
          {!last && (
            <Button variant="ghost" onClick={() => onDone()}>
              Skip
            </Button>
          )}
          <Button onClick={() => (last ? onDone(start) : setI(i + 1))}>{!last ? 'Next' : start ? 'Publish your first service' : 'Go to the console'}</Button>
        </div>
      </div>
    </main>
  )
}
