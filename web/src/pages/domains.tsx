import { useEffect, useRef, useState, type ReactNode } from 'react'
import { CircleCheck, Loader2, Plus, TriangleAlert } from 'lucide-react'
import type { Domain, DomainDNS } from '@/api/types.gen'
import type { Scope } from '@/App'
import { ActionError, Confirm, EmptyState, FormPanel, Loadable, Mono, PageHeader, TextField } from '@/components/common'
import { RecordToAdd, useDomainDNS } from '@/components/domain-dns'
import { Button } from '@/components/ui/button'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { pointRecord, problem, ready } from '@/lib/domains'
import { useSession } from '@/lib/session'

export function DomainsPage({ scope }: { scope: Scope }) {
  const { me, settings } = useSession()
  const path = `${scope.base}/domains`
  const domains = useGet<Domain[]>(path)
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const add = useChange((n: string) => api('POST', path, { name: n }), [path])
  const edit = can(me, 'operator')
  const dd = settings.default_domain
  const org = scope.kind === 'org' ? scope.org : ''
  return (
    <>
      <PageHeader title="Domains" description={(dd ? `Addresses under ${org}.${dd} work without this. ` : '') + 'To use a domain of your own, add it here and create two DNS records.'}>
        {edit && !adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            Add domain
          </Button>
        )}
      </PageHeader>
      {adding && (
        <FormPanel
          title="Add a domain"
          submit="Add domain"
          pending={add.isPending}
          error={add.error}
          onCancel={() => setAdding(false)}
          onSubmit={() =>
            add.mutate(name, {
              onSuccess: () => {
                setAdding(false)
                setName('')
              },
            })
          }
        >
          <TextField
            id="domain-name"
            label="Domain"
            required
            placeholder="apps.example.com"
            help="Your services get addresses under it, such as wiki.apps.example.com. A part of your domain, like apps, keeps your website and email out of it."
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoFocus
          />
        </FormPanel>
      )}
      <Loadable query={domains} cols={3}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No domains yet">Add one to publish services under your own addresses.</EmptyState>
          ) : (
            <ul className="space-y-4">
              {list.map((d) => (
                <li key={d.name}>
                  <DomainCard scope={scope} domain={d} edit={edit} />
                </li>
              ))}
            </ul>
          )
        }
      </Loadable>
    </>
  )
}

type State = 'done' | 'todo' | 'wrong' | 'busy'

function Mark({ state }: { state: State }) {
  if (state === 'done') return <CircleCheck aria-hidden className="size-5 shrink-0 text-success" />
  if (state === 'wrong') return <TriangleAlert aria-hidden className="size-5 shrink-0 text-warning" />
  return <Loader2 aria-hidden className="size-5 shrink-0 animate-spin text-muted-foreground motion-reduce:animate-none" />
}

function Step({ title, state, status, children }: { title: string; state: State; status: string; children?: ReactNode }) {
  return (
    <li className="flex items-start gap-3">
      <Mark state={state} />
      <div className="min-w-0 flex-1 space-y-3 text-sm">
        <div>
          <p className="font-medium">{title}</p>
          <p role="status" className="mt-0.5 break-words text-muted-foreground">
            {status}
          </p>
        </div>
        {children}
      </div>
    </li>
  )
}

function DomainCard({ scope, domain: d, edit }: { scope: Scope; domain: Domain; edit: boolean }) {
  const { settings } = useSession()
  const path = `${scope.base}/domains`
  const dns = useDomainDNS(scope, d.name)
  const verify = useChange((n: string) => api('POST', `${path}/${enc(n)}/verify`), [path, `${scope.base}/resources`])
  const remove = useChange((n: string) => api('DELETE', `${path}/${enc(n)}`), [path])
  const look = dns.data
  // As soon as the record is there, the domain is verified without a click.
  const tried = useRef(false)
  const proven = !!look?.proven
  const { mutate } = verify
  useEffect(() => {
    if (d.verified || !proven || !edit || tried.current) return
    tried.current = true
    mutate(d.name)
  }, [d.name, d.verified, proven, edit, mutate])

  const all = d.verified && !!look && ready(look)
  return (
    <section aria-label={d.name} className="rounded-lg border bg-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h3 className="font-semibold break-all">{d.name}</h3>
          <p className="text-sm text-muted-foreground">{all ? 'Ready. Choose it when you publish or edit a service.' : d.lapsed_at ? 'No longer verified. Services under it are off until the TXT record is back.' : dns.isPending ? 'Looking at your DNS…' : 'Not ready yet. We check every few seconds while this page is open.'}</p>
        </div>
        <div className="flex gap-1">
          {!all && (
            <Button
              variant="outline"
              size="sm"
              disabled={dns.isFetching}
              onClick={() => {
                tried.current = false
                verify.reset()
                void dns.refetch()
              }}
              aria-label={`Check the DNS records of ${d.name} now`}
            >
              Check now
            </Button>
          )}
          {edit && (
            <Confirm
              title={`Remove ${d.name}?`}
              description="Services can no longer use addresses under it. A domain that services still use cannot be removed."
              confirm="Remove domain"
              onConfirm={() => remove.mutateAsync(d.name)}
            >
              <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Remove ${d.name}`}>
                Remove
              </Button>
            </Confirm>
          )}
        </div>
      </div>
      {(verify.error || dns.error) && (
        <div className="mt-4">
          <ActionError error={verify.error ?? dns.error} />
        </div>
      )}
      <ol className="mt-5 space-y-6 border-t pt-5">
        <Step
          title="1. Show that the domain is yours"
          state={d.verified ? 'done' : d.lapsed_at && !proven ? 'wrong' : 'todo'}
          status={d.verified ? 'Done. We have verified domain ownership.' : proven ? 'We see the record.' : d.lapsed_at ? 'The record is gone from your DNS. Add it again, and keep it.' : 'Add this record at your DNS provider, and keep it.'}
        >
          {!d.verified && <RecordToAdd record={{ type: 'TXT', name: d.txt_name ?? '', value: d.txt_value ?? '' }} />}
        </Step>
        <PointStep domain={d.name} look={look} edge={settings.edge_host ?? ''} />
        {look?.hosts.map((h) => {
          // What is wrong with every name is said once, above.
          const same = h.state === look.wildcard.state && h.state !== 'ok' && h.hostname !== d.name
          if (same || (h.state === 'ok' && h.certificate)) return null
          return (
            <Step
              key={h.hostname}
              title={h.hostname}
              state={h.state === 'ok' ? 'busy' : 'wrong'}
              status={h.state === 'ok' ? 'It leads here. Its certificate is on its way, which usually takes a minute.' : problem(h, look.edge)}
            >
              {h.hostname === d.name && h.state === 'missing' && settings.edge_host && (
                <>
                  <p>The record with * does not include the domain itself, so this service needs one more. If your DNS provider refuses a CNAME here, use an A record to {(look.edge ?? []).join(' or ')}.</p>
                  <RecordToAdd record={pointRecord(d.name, settings.edge_host)} />
                </>
              )}
            </Step>
          )
        })}
      </ol>
    </section>
  )
}

function PointStep({ domain, look, edge }: { domain: string; look?: DomainDNS; edge: string }) {
  const w = look?.wildcard
  const ok = w?.state === 'ok'
  const own = !!look?.hosts.length && look.hosts.every((h) => h.state === 'ok')
  return (
    <Step
      title="2. Point it at this server"
      state={ok ? 'done' : w?.state === 'elsewhere' || w?.state === 'unknown' ? 'wrong' : 'todo'}
      status={
        ok
          ? `Done. Every address under ${domain} leads here.`
          : w && w.state !== 'missing'
            ? problem(w, look?.edge)
            : own
              ? 'Your services have DNS records of their own, and those work. With this one, new services work at once.'
              : 'Add this record too, and keep it. Without it, no address under the domain works.'
      }
    >
      {ok ? (
        <p className="text-muted-foreground">
          <Mono>*.{domain}</Mono> to <Mono>{edge}</Mono>
        </p>
      ) : (
        <>
          <RecordToAdd record={pointRecord(`*.${domain}`, edge)} />
          <p className="text-muted-foreground">Some DNS providers add your domain to the name by themselves. Leave that part out there.</p>
        </>
      )}
    </Step>
  )
}
