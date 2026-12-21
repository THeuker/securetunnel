import { useState } from 'react'
import { Link } from 'react-router'
import { ArrowRight, Plus, Trash2 } from 'lucide-react'
import { useQueries } from '@tanstack/react-query'
import type { Connector, Resource, ServiceToken, Site } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Confirm, EmptyState, FormPanel, Loadable, Mono, NAME_HELP, NAME_PATTERN, PageHeader, SelectField, Sub, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, list, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'

function access(r: Resource) {
  if (r.type === 'tcp') return ['Public', 'TCP is never behind sign-in']
  if (r.access === 'public') return ['Public', 'No sign-in']
  if (r.policy_only) return ['Single sign-on', 'Policies decide']
  const rules: string[] = []
  if (r.allow_emails?.length) rules.push(r.allow_emails.join(', '))
  if (r.allow_domains?.length) rules.push('@' + r.allow_domains.join(', @'))
  if (r.allow_groups?.length) rules.push('groups ' + r.allow_groups.join(', '))
  const people = rules.length ? rules.join('; ') : 'Anyone in the organization'
  const tokens = r.allow_service_tokens?.length ? `; tokens ${r.allow_service_tokens.join(', ')}` : ''
  return ['Single sign-on', people + tokens]
}

export function ResourcesPage({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const resources = useGet<Resource[]>(`${scope.base}/resources`)
  const sites = useGet<Site[]>(`${scope.base}/sites`)
  const connectors = useQueries({
    queries: (sites.data ?? []).map((s) => ({
      queryKey: ['GET', `${scope.base}/sites/${enc(s.name)}/connectors`],
      queryFn: () => api<Connector[]>('GET', `${scope.base}/sites/${enc(s.name)}/connectors`),
    })),
  })
  const live: Record<string, number | undefined> = {}
  ;(sites.data ?? []).forEach((s, i) => {
    const c = connectors[i]?.data
    live[s.name] = c ? (c ?? []).filter((x) => x.status === 'active').length : undefined
  })
  const [adding, setAdding] = useState(false)
  const [fresh, setFresh] = useState('')
  const del = useChange((name: string) => api('DELETE', `${scope.base}/resources/${enc(name)}`), [`${scope.base}/resources`])
  const edit = can(me, 'operator')
  const noSites = sites.isSuccess && !sites.data?.length

  return (
    <>
      <PageHeader title="Resources" description="What the edges publish, and where each request goes.">
        {edit && !adding && (
          <Button variant="outline" disabled={!sites.data?.length} onClick={() => setAdding(true)}>
            <Plus />
            Add resource
          </Button>
        )}
      </PageHeader>
      {adding && (
        <AddResource
          scope={scope}
          sites={sites.data ?? []}
          onClose={() => setAdding(false)}
          onAdded={(n) => {
            setFresh(n)
            setAdding(false)
          }}
        />
      )}
      {noSites ? (
        <EmptyState
          title="No sites yet"
          action={
            <Button asChild>
              <Link to={`${scope.base}/sites`}>Go to sites</Link>
            </Button>
          }
        >
          A resource lives in a site. Add a site and enroll a connector there first.
        </EmptyState>
      ) : (
        <Loadable query={resources} cols={6}>
          {(rs) =>
            !rs?.length ? (
              <EmptyState title="No resources yet">Add one to publish an app or a TCP service from one of your sites.</EmptyState>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Resource</TableHead>
                    <TableHead>Address</TableHead>
                    <TableHead className="w-6 px-0">
                      <span className="sr-only">to</span>
                    </TableHead>
                    <TableHead>Site</TableHead>
                    <TableHead>Target</TableHead>
                    <TableHead>Access</TableHead>
                    {edit && (
                      <TableHead>
                        <span className="sr-only">Actions</span>
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rs.map((r) => {
                    const n = live[r.site]
                    const [a, sub] = access(r)
                    return (
                      <TableRow key={r.name} className={r.name === fresh ? 'bg-accent/60' : undefined}>
                        <TableCell className="font-medium">{r.name}</TableCell>
                        <TableCell>
                          {r.type === 'tcp' ? <Mono>:{r.listen_port}</Mono> : <Mono>{r.hostname}</Mono>}
                          <Sub>{r.type === 'tcp' ? 'TCP on every edge' : r.scheme === 'https' ? 'HTTPS to the target' : 'HTTP to the target'}</Sub>
                        </TableCell>
                        <TableCell className="w-6 px-0 text-muted-foreground">
                          <ArrowRight className="size-4" aria-hidden />
                        </TableCell>
                        <TableCell>
                          {r.site}
                          {n === undefined ? (
                            <Sub>&nbsp;</Sub>
                          ) : n ? (
                            <Sub>
                              {n} connector{n > 1 ? 's' : ''}
                            </Sub>
                          ) : (
                            <Sub className="text-destructive">No connector</Sub>
                          )}
                        </TableCell>
                        <TableCell>
                          <Mono>{r.target}</Mono>
                        </TableCell>
                        <TableCell>
                          {a}
                          <Sub>{sub}</Sub>
                        </TableCell>
                        {edit && (
                          <TableCell className="text-right">
                            <Confirm
                              title={`Delete ${r.name}?`}
                              description="The edges stop serving it within a second. You can add it again later."
                              confirm="Delete resource"
                              onConfirm={() => del.mutateAsync(r.name)}
                            >
                              <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Delete ${r.name}`}>
                                <Trash2 />
                                Delete
                              </Button>
                            </Confirm>
                          </TableCell>
                        )}
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            )
          }
        </Loadable>
      )}
    </>
  )
}

function AddResource({ scope, sites, onClose, onAdded }: { scope: Scope & { kind: 'org' } | Scope; sites: Site[]; onClose: () => void; onAdded: (name: string) => void }) {
  const { settings } = useSession()
  const org = scope.kind === 'org' ? scope.org : ''
  const [v, setV] = useState({
    type: 'http',
    name: '',
    hostname: '',
    listen_port: '',
    site: sites[0]?.name ?? '',
    target: '',
    scheme: 'http',
    access: 'sso',
    emails: '',
    domains: '',
    groups: '',
    tokens: '',
    policyOnly: false,
  })
  const tokens = useGet<ServiceToken[]>(`${scope.base}/service-tokens`)
  const tokenNames = (tokens.data ?? []).map((t) => t.name)
  const set = (k: keyof typeof v) => (e: React.ChangeEvent<HTMLInputElement>) => setV({ ...v, [k]: e.target.value })
  const add = useChange((r: Resource) => api('POST', `${scope.base}/resources`, r), [`${scope.base}/resources`])
  const http = v.type === 'http'
  const sso = http && v.access === 'sso'
  const dd = settings.default_domain
  return (
    <FormPanel
      title="Add a resource"
      submit="Add resource"
      pending={add.isPending}
      error={add.error}
      onCancel={onClose}
      onSubmit={() => {
        const r: Resource = { name: v.name, type: v.type, site: v.site, target: v.target }
        if (!http) r.listen_port = Number(v.listen_port)
        else {
          Object.assign(r, { hostname: v.hostname.toLowerCase(), scheme: v.scheme, access: v.access })
          if (sso && v.policyOnly) r.policy_only = true
          else if (sso)
            Object.assign(r, { allow_emails: list(v.emails), allow_domains: list(v.domains), allow_groups: list(v.groups), allow_service_tokens: list(v.tokens) })
        }
        add.mutate(r, { onSuccess: () => onAdded(v.name) })
      }}
    >
      <SelectField id="res-type" label="Type" value={v.type} onChange={(type) => setV({ ...v, type })} options={[['http', 'HTTP, by hostname'], ['tcp', 'TCP, by port']]} />
      <TextField id="res-name" label="Name" required pattern={NAME_PATTERN} help={NAME_HELP} placeholder="wiki" value={v.name} onChange={set('name')} autoFocus />
      {http ? (
        <TextField
          id="res-hostname"
          label="Hostname"
          required
          placeholder={dd ? `wiki.${org}.${dd}` : 'wiki.example.com'}
          help={dd ? `Under ${org}.${dd}, or a verified domain.` : 'Under a verified domain.'}
          value={v.hostname}
          onChange={set('hostname')}
        />
      ) : (
        <TextField id="res-port" label="Port on the edges" type="number" required min={1} max={65535} inputMode="numeric" value={v.listen_port} onChange={set('listen_port')} />
      )}
      <SelectField id="res-site" label="Site" value={v.site} onChange={(site) => setV({ ...v, site })} options={sites.map((s) => [s.name, s.name])} />
      <TextField id="res-target" label="Target in the site" required placeholder="10.0.0.5:8080" help="host:port, as the connector reaches it." value={v.target} onChange={set('target')} />
      {http && <SelectField id="res-scheme" label="Target speaks" value={v.scheme} onChange={(scheme) => setV({ ...v, scheme })} options={[['http', 'HTTP'], ['https', 'HTTPS']]} />}
      {http && (
        <SelectField id="res-access" label="Access" value={v.access} onChange={(a) => setV({ ...v, access: a })} options={[['sso', 'Single sign-on'], ['public', 'Public, no sign-in']]} />
      )}
      {sso && !v.policyOnly && (
        <>
          <TextField id="res-emails" label="Allow emails" placeholder="ana@example.com, li@example.com" value={v.emails} onChange={set('emails')} />
          <TextField id="res-domains" label="Allow email domains" placeholder="example.com" value={v.domains} onChange={set('domains')} />
          <TextField id="res-groups" label="Allow groups" placeholder="engineering" value={v.groups} onChange={set('groups')} />
          <TextField
            id="res-tokens"
            label="Allow service tokens"
            placeholder={tokenNames[0] ?? 'uptime-monitor'}
            help={tokenNames.length ? `Yours: ${tokenNames.join(', ')}.` : 'For scripts and machines. None yet.'}
            value={v.tokens}
            onChange={set('tokens')}
          />
        </>
      )}
      {sso && (
        <div className="col-span-full flex items-center gap-2">
          <Checkbox id="res-policy-only" checked={v.policyOnly} onCheckedChange={(c) => setV({ ...v, policyOnly: c === true })} />
          <Label htmlFor="res-policy-only" className="font-normal">
            Only policies decide (no built-in rule)
          </Label>
        </div>
      )}
    </FormPanel>
  )
}
