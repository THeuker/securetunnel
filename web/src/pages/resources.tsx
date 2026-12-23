import { useState } from 'react'
import { Link } from 'react-router'
import { ArrowRight, Pencil, Plus, Trash2 } from 'lucide-react'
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
  if (r.access === 'public') return ['Public', r.allow_ips?.length ? 'Only from ' + r.allow_ips.join(', ') : 'No sign-in, from anywhere']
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
  // The form shows for a new resource (null) or one being edited.
  const [form, setForm] = useState<Resource | null | undefined>(undefined)
  const [fresh, setFresh] = useState('')
  const del = useChange((name: string) => api('DELETE', `${scope.base}/resources/${enc(name)}`), [`${scope.base}/resources`])
  const edit = can(me, 'operator')
  const noSites = sites.isSuccess && !sites.data?.length

  return (
    <>
      <PageHeader title="Resources" description="What the edges publish, and where each request goes.">
        {edit && form === undefined && (
          <Button variant="outline" disabled={!sites.data?.length} onClick={() => setForm(null)}>
            <Plus />
            Add resource
          </Button>
        )}
      </PageHeader>
      {form !== undefined && (
        <ResourceForm
          key={form?.name ?? ''}
          scope={scope}
          sites={sites.data ?? []}
          existing={form ?? undefined}
          onClose={() => setForm(undefined)}
          onSaved={(n) => {
            setFresh(n)
            setForm(undefined)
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
                          {r.hostname ? <Mono>{r.hostname}</Mono> : <Mono>:{r.listen_port}</Mono>}
                          <Sub>{r.type !== 'tcp' ? (r.scheme === 'https' ? 'HTTPS to the target' : 'HTTP to the target') : r.hostname ? 'TCP, with st access tcp' : 'TCP port on every edge'}</Sub>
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
                          <TableCell className="text-right whitespace-nowrap">
                            <Button
                              variant="ghost"
                              size="sm"
                              aria-label={`Edit ${r.name}`}
                              onClick={() => {
                                setForm(r)
                                window.scrollTo({ top: 0 })
                              }}
                            >
                              <Pencil />
                              Edit
                            </Button>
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

// ResourceForm adds a resource or, given one, edits it. A resource keeps its
// name and type: policies refer to it by name, and the type decides whether
// it has a hostname or a port.
function ResourceForm({
  scope,
  sites,
  existing,
  onClose,
  onSaved,
}: {
  scope: Scope
  sites: Site[]
  existing?: Resource
  onClose: () => void
  onSaved: (name: string) => void
}) {
  const { settings } = useSession()
  const org = scope.kind === 'org' ? scope.org : ''
  const e = existing
  const join = (l?: string[] | null) => (l ?? []).join(', ')
  const [v, setV] = useState({
    type: e?.type === 'tcp' ? 'tcp' : 'http',
    name: e?.name ?? '',
    hostname: e?.hostname ?? '',
    listen_port: e?.listen_port ? String(e.listen_port) : '',
    site: e?.site ?? sites[0]?.name ?? '',
    target: e?.target ?? '',
    scheme: e?.scheme === 'https' ? 'https' : 'http',
    access: e?.access === 'public' ? 'public' : 'sso',
    emails: join(e?.allow_emails),
    domains: join(e?.allow_domains),
    groups: join(e?.allow_groups),
    tokens: join(e?.allow_service_tokens),
    ips: join(e?.allow_ips),
    policyOnly: e?.policy_only ?? false,
  })
  const tokens = useGet<ServiceToken[]>(`${scope.base}/service-tokens`)
  const tokenNames = (tokens.data ?? []).map((t) => t.name)
  const set = (k: keyof typeof v) => (ev: React.ChangeEvent<HTMLInputElement>) => setV({ ...v, [k]: ev.target.value })
  const save = useChange(
    (r: Resource) => (e ? api('PUT', `${scope.base}/resources/${enc(e.name)}`, r) : api('POST', `${scope.base}/resources`, r)),
    [`${scope.base}/resources`],
  )
  const http = v.type === 'http'
  const sso = v.access === 'sso'
  const named = http || sso // has a hostname; a public TCP resource has a port
  const dd = settings.default_domain
  const siteOptions: [string, string][] = sites.map((s) => [s.name, s.name])
  if (e && !sites.some((s) => s.name === e.site)) siteOptions.unshift([e.site, e.site])
  return (
    <FormPanel
      title={e ? `Edit ${e.name}` : 'Add a resource'}
      submit={e ? 'Save changes' : 'Add resource'}
      pending={save.isPending}
      error={save.error}
      onCancel={onClose}
      onSubmit={() => {
        // Start from the resource as it is, so settings this form does not
        // show, such as the TLS server name, are kept.
        const r: Resource = { ...(e ?? {}), name: v.name, type: v.type, site: v.site, target: v.target, access: v.access }
        Object.assign(r, { hostname: '', listen_port: 0, allow_emails: [], allow_domains: [], allow_groups: [], allow_service_tokens: [], allow_ips: [], policy_only: false })
        if (named) r.hostname = v.hostname.trim().toLowerCase()
        else r.listen_port = Number(v.listen_port)
        if (http) r.scheme = v.scheme
        if (!sso) r.allow_ips = list(v.ips)
        else if (v.policyOnly) r.policy_only = true
        else Object.assign(r, { allow_emails: list(v.emails), allow_domains: list(v.domains), allow_groups: list(v.groups), allow_service_tokens: list(v.tokens) })
        save.mutate(r, { onSuccess: () => onSaved(v.name) })
      }}
    >
      {e ? (
        <>
          <TextField id="res-type" label="Type" value={http ? 'HTTP' : 'TCP'} readOnly disabled help="Fixed. For another type, add a new resource." />
          <TextField id="res-name" label="Name" value={v.name} readOnly disabled help="Fixed: policies refer to it by name." />
        </>
      ) : (
        <>
          <SelectField id="res-type" label="Type" value={v.type} onChange={(type) => setV({ ...v, type })} options={[['http', 'HTTP'], ['tcp', 'TCP: SSH, RDP, databases']]} />
          <TextField id="res-name" label="Name" required pattern={NAME_PATTERN} help={NAME_HELP} placeholder="wiki" value={v.name} onChange={set('name')} autoFocus />
        </>
      )}
      {named ? (
        <TextField
          id="res-hostname"
          label="Hostname"
          required
          placeholder={(http ? 'wiki' : 'ssh') + (dd ? `.${org}.${dd}` : '.example.com')}
          help={(dd ? `Under ${org}.${dd}, or a verified domain.` : 'Under a verified domain.') + (http ? '' : ' Users connect with st access tcp.')}
          value={v.hostname}
          onChange={set('hostname')}
          autoFocus={!!e}
        />
      ) : (
        <TextField id="res-port" label="Port on the edges" type="number" required min={1} max={65535} inputMode="numeric" value={v.listen_port} onChange={set('listen_port')} autoFocus={!!e} />
      )}
      <SelectField id="res-site" label="Site" value={v.site} onChange={(site) => setV({ ...v, site })} options={siteOptions} />
      <TextField id="res-target" label="Target in the site" required placeholder="10.0.0.5:8080" help="host:port, as the connector reaches it." value={v.target} onChange={set('target')} />
      {http && <SelectField id="res-scheme" label="Target speaks" value={v.scheme} onChange={(scheme) => setV({ ...v, scheme })} options={[['http', 'HTTP'], ['https', 'HTTPS']]} />}
      <SelectField
        id="res-access"
        label="Access"
        value={v.access}
        onChange={(a) => setV({ ...v, access: a })}
        options={
          http
            ? [['sso', 'Single sign-on'], ['public', 'Public, no sign-in']]
            : [['sso', 'Single sign-on, with st access'], ['public', 'Public port on every edge']]
        }
      />
      {!sso && (
        <TextField id="res-ips" label="Allow addresses" placeholder="203.0.113.7, 198.51.100.0/24" help="Addresses or CIDRs. Leave empty to let in anyone." value={v.ips} onChange={set('ips')} />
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
      {e && (e.hostname ?? '') !== (named ? v.hostname.trim().toLowerCase() : '') && e.hostname && (
        <p className="col-span-full text-sm text-muted-foreground">Signed-in users sign in again on the new hostname. Links to {e.hostname} stop working.</p>
      )}
    </FormPanel>
  )
}
