import { useEffect, useRef, useState, type ReactNode } from 'react'
import { ArrowRight } from 'lucide-react'
import type { Whoami, Settings } from '@/api/types.gen'
import { Mono } from '@/components/common'
import { Button } from '@/components/ui/button'
import { isStaff } from '@/lib/api'
import { useSession } from '@/lib/session'
import { cn } from '@/lib/utils'

type Node = 'visitor' | 'edge' | 'connector' | 'app'

export interface Screen {
  title: string
  at: Node[]
  body: ReactNode
}

// tourScreens explains how a visitor reaches an app, with what this person
// wanted to reach first as the example. Organization admins skip what the
// provider runs for them.
export function tourScreens(me: Whoami, settings: Settings): Screen[] {
  const staff = isStaff(me)
  const { type, org, first } = settings.instance ?? { type: 'msp' }
  const msp = type === 'msp'
  const domain = settings.default_domain
  const slug = me.org || org || 'acme'
  const [thing, app] = first === 'ssh' ? ['server', 'ssh'] : first === 'database' ? ['database', 'db'] : ['app', 'wiki']
  const tcp = first === 'ssh' || first === 'database'
  const address = `${app}.${slug}.${domain ?? 'example.com'}`

  const screens: Screen[] = [
    {
      title: `How people reach your ${thing}`,
      at: ['visitor', 'edge', 'connector', 'app'],
      body: (
        <>
          <p>
            Someone opens <Mono className="break-all">{address}</Mono>. The edge signs them in and passes the request to a connector in your network, which hands it to your {thing}.
          </p>
          <p>Your network needs no open ports, no VPN and no fixed address.</p>
        </>
      ),
    },
  ]
  if (staff)
    screens.push({
      title: 'The edge is the front door',
      at: ['edge'],
      body: (
        <>
          <p>An edge is a public server that receives visitors, takes care of certificates and asks people to sign in. This server already has one built in, so there is nothing to do.</p>
          <p>Later you can add more, for example closer to people in another country.</p>
        </>
      ),
    })
  screens.push(
    {
      title: 'The connector sits in your network',
      at: ['connector'],
      body: (
        <>
          <p>A connector is a small program that you run near your {thing}, on a server, a NAS or in Docker. It only dials out to the edge.</p>
          <p>It reaches the targets you publish and nothing else. Run two in one place, and one can stop without anybody noticing.</p>
        </>
      ),
    },
    {
      title: 'You decide who gets in',
      at: ['visitor', 'edge'],
      body: (
        <>
          <p>Unless you choose otherwise, everyone who can sign in to your organization can open a new {thing}. You can limit it to email addresses, domains or groups.</p>
          <p>Policies add finer rules, such as office hours or read-only access. A rule that forbids always wins.</p>
          {tcp && (
            <p>
              For a {thing}, people run <Mono>st access tcp</Mono> on their own computer. It signs them in through the browser first.
            </p>
          )}
        </>
      ),
    },
  )
  if (staff && msp)
    screens.push({
      title: 'Every customer has an organization',
      at: [],
      body: (
        <>
          <p>An organization has its own apps, sign-in, rules and admins. Customers never see each other. Yours is one of them.</p>
          <p>Inside it, a site is one place with a network, such as an office. Connectors belong to a site.</p>
        </>
      ),
    })
  else
    screens.push({
      title: 'A site is one of your networks',
      at: ['connector', 'app'],
      body: (
        <>
          <p>Make a site for each place with a network, such as an office, a home or a data center. Connectors belong to a site.</p>
          <p>Each {thing} you publish belongs to the site where it runs.</p>
        </>
      ),
    })
  screens.push({
    title: 'Addresses work right away',
    at: ['visitor'],
    body: (
      <>
        {domain ? (
          <p>
            Everything under <Mono className="break-all">{`${slug}.${domain}`}</Mono> is yours to use, certificates included.
          </p>
        ) : (
          <p>Your provider can tell you which addresses you can use.</p>
        )}
        <p>To use your own domain, add it under Domains and prove that it is yours with a DNS record.</p>
      </>
    ),
  })
  return screens
}

const LABELS: Record<Node, string> = { visitor: 'Visitor', edge: 'Edge', connector: 'Connector', app: 'App' }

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

export function Tour({ onDone }: { onDone: () => void }) {
  const { me, settings } = useSession()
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
            <Button variant="ghost" onClick={onDone}>
              Skip
            </Button>
          )}
          <Button onClick={() => (last ? onDone() : setI(i + 1))}>{last ? 'Go to the console' : 'Next'}</Button>
        </div>
      </div>
    </main>
  )
}
