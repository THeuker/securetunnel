import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, Navigate } from 'react-router'
import { useQueries } from '@tanstack/react-query'
import { Loader2 } from 'lucide-react'
import type { Connector, EnrollmentToken, Resource, Site } from '@/api/types.gen'
import type { Scope } from '@/App'
import { ActionError, ErrorState, TextField } from '@/components/common'
import { EnrollPanel } from '@/components/enroll-panel'
import { ServiceCheck } from '@/components/service-check'
import { ServiceForm } from '@/components/service-form'
import { Button } from '@/components/ui/button'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { shortName } from '@/lib/names'
import { labelOf } from '@/lib/services'
import { useSession } from '@/lib/session'
import { freeName } from '@/lib/target'

// PublishPage takes someone from nothing to a working service: connect a
// network if none is, say what to publish, and see that it answers.
export function PublishPage({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const sites = useGet<Site[]>(`${scope.base}/sites`)
  const connectors = useQueries({
    queries: (sites.data ?? []).map((s) => ({
      queryKey: ['GET', `${scope.base}/sites/${enc(s.name)}/connectors`],
      queryFn: () => api<Connector[]>('GET', `${scope.base}/sites/${enc(s.name)}/connectors`),
    })),
  })
  const [enroll, setEnroll] = useState<{ site: string; token: EnrollmentToken } | null>(null)
  const [step, setStep] = useState<'network' | 'service' | null>(null)
  const [site, setSite] = useState('') // the network just connected
  const [first, setFirst] = useState(false) // started without a network
  const [done, setDone] = useState<Resource | null>(null)
  const [editing, setEditing] = useState(false)

  if (!can(me, 'operator')) return <Navigate to={`${scope.base}/resources`} replace />
  if (sites.isError) return <ErrorState error={sites.error} retry={() => void sites.refetch()} />
  if (!sites.data || connectors.some((c) => c.isPending)) return <Loader2 aria-label="Loading" className="mx-auto size-6 animate-spin text-muted-foreground" />

  // Connectors from before v0.1.5 do not report tunnels; count them as there.
  const online = sites.data.filter((_, i) => connectors[i]?.data?.some((c) => c.status === 'active' && c.tunnels !== 0)).map((s) => s.name)
  const at = step ?? (online.length ? 'service' : 'network')

  if (done && !editing)
    return (
      <Column title={labelOf(done)} lead="This is your service. Change it any time under Resources.">
        <ServiceCheck key={JSON.stringify(done)} scope={scope} resource={done} onEdit={() => setEditing(true)} onChanged={setDone} />
        <div className="mt-6 flex flex-wrap gap-2">
          <Button
            variant="outline"
            onClick={() => {
              setDone(null)
              setFirst(false)
              setStep('service')
            }}
          >
            Publish another
          </Button>
          <Button variant="ghost" asChild>
            <Link to={`${scope.base}/resources`}>See all services</Link>
          </Button>
        </div>
      </Column>
    )

  if (at === 'network')
    return (
      <Column
        step={first || !online.length ? 1 : undefined}
        title={online.length ? 'Connect another network' : 'Connect your network'}
        lead="You run one small program there, the connector. It only dials out, so you open no ports, and it reaches nothing except what you publish."
      >
        {enroll ? (
          <EnrollPanel
            scope={scope}
            site={enroll.site}
            token={enroll.token}
            onConnected={() => {
              setSite(enroll.site)
              setEnroll(null)
              setStep('service')
            }}
          />
        ) : (
          <Network
            scope={scope}
            sites={sites.data}
            another={online.length > 0}
            onToken={(s, token) => {
              setFirst(!online.length)
              setStep('network')
              setEnroll({ site: s, token })
            }}
          />
        )}
        <p className="mt-6 text-sm">
          {online.length > 0 ? (
            <Button variant="link" className="h-auto p-0" onClick={() => setStep('service')}>
              Back to publishing a service
            </Button>
          ) : (
            sites.data.length > 0 && (
              <Button variant="link" className="h-auto p-0" onClick={() => setStep('service')}>
                Publish a service first, and connect later
              </Button>
            )
          )}
        </p>
      </Column>
    )

  return (
    <Column
      step={first ? 2 : undefined}
      title={editing ? `Change ${labelOf(done!)}` : 'What do you want to publish?'}
      lead={site && !editing ? `${site} is connected. Now choose what people can reach there.` : 'It gets its own address with HTTPS, and only the people you choose can open it.'}
    >
      <ServiceForm
        key={editing ? done!.name : 'new'}
        scope={scope}
        sites={sites.data}
        site={site || online[0]}
        existing={editing ? done! : undefined}
        onCancel={editing ? () => setEditing(false) : undefined}
        onSaved={(r) => {
          setDone(r)
          setEditing(false)
        }}
      />
      {!editing && (
        <p className="mt-6 border-t pt-6 text-sm text-muted-foreground">
          Is it in a network that is not connected yet?{' '}
          <Button variant="link" className="h-auto p-0" onClick={() => setStep('network')}>
            Connect a network
          </Button>
        </p>
      )}
    </Column>
  )
}

function Column({ step, title, lead, children }: { step?: number; title: string; lead: string; children: ReactNode }) {
  const ref = useRef<HTMLHeadingElement>(null)
  useEffect(() => ref.current?.focus(), [title])
  return (
    <div className="mx-auto max-w-2xl">
      {step && <p className="mb-2 text-sm text-muted-foreground">Step {step} of 2</p>}
      <h2 ref={ref} tabIndex={-1} className="text-2xl font-semibold tracking-tight outline-none">
        {title}
      </h2>
      <p className="mt-2 mb-8 text-muted-foreground">{lead}</p>
      {children}
    </div>
  )
}

function Network({ scope, sites, another, onToken }: { scope: Scope; sites: Site[]; another: boolean; onToken: (site: string, t: EnrollmentToken) => void }) {
  const { settings } = useSession()
  const [name, setName] = useState(() => {
    const usual = settings.instance.type === 'solo' ? 'home' : 'office'
    if (sites.length && !another) return sites[0].name
    return another ? '' : usual
  })
  const slug = shortName(name)
  const create = useChange(async () => {
    if (!sites.some((s) => s.name === slug)) await api('POST', `${scope.base}/sites`, { name: slug })
    const path = `${scope.base}/sites/${enc(slug)}`
    const have = await api<Connector[] | null>('GET', `${path}/connectors`)
    return api<EnrollmentToken>('POST', `${path}/enrollment-tokens`, { name: freeName('connector', (have ?? []).map((c) => c.name)) })
  }, [`${scope.base}/sites`])
  return (
    <form
      className="grid gap-5"
      onSubmit={(e) => {
        e.preventDefault()
        if (slug) create.mutate(undefined, { onSuccess: (t) => onToken(slug, t) })
      }}
    >
      <TextField id="network-name" label="Where is it?" required maxLength={63} help="A name for this place, such as an office, a home or a data center." placeholder="office" value={name} onChange={(e) => setName(e.target.value)} />
      <ActionError error={create.error} />
      <Button type="submit" className="justify-self-start" disabled={create.isPending || !slug}>
        {create.isPending && <Loader2 className="animate-spin" />}
        Get the command
      </Button>
    </form>
  )
}
