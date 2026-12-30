import { useState } from 'react'
import { ChevronDown, Loader2 } from 'lucide-react'
import { Link } from 'react-router'
import type { Domain, Resource, Site } from '@/api/types.gen'
import type { Scope } from '@/App'
import { AccessFields, ModeToggle, useAccessMode } from '@/components/access-fields'
import { ActionError, Field, Mono, SelectField, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { accessFields, accessOf, accessProblem, DEFAULT_ACCESS, needsAdvanced } from '@/lib/access'
import { api, enc, useChange, useGet } from '@/lib/api'
import { shortName } from '@/lib/names'
import { ANY, joinHost, labelOf, splitHost, type Address } from '@/lib/services'
import { useSession } from '@/lib/session'
import { freeName, isLoopback, parseTarget, SERVICE_KINDS, showTarget, type ServiceKind } from '@/lib/target'
import { cn } from '@/lib/utils'

// limitOptions keeps a limit that was set with the API.
function limitOptions(current: number, unit: string): [string, string][] {
  const say = (n: number) => `${n.toLocaleString('en-US')} ${unit} a minute`
  const out: [string, string][] = [
    ['0', `Normal: ${say(6000)}`],
    ['600', `Strict: ${say(600)}`],
    ['60000', `High: ${say(60000)}`],
    ['-1', 'No limit'],
  ]
  if (!out.some(([v]) => v === String(current))) out.push([String(current), say(current)])
  return out
}

// ServiceForm publishes a service or, given one, edits it. What people type
// as its name is its label, which can change. The name that policies refer to
// is made from the first label and stays, as does the type, which decides
// whether it opens in a browser.
export function ServiceForm({
  scope,
  sites,
  site,
  existing: e,
  onCancel,
  onSaved,
}: {
  scope: Scope
  sites: Site[]
  site?: string
  existing?: Resource
  onCancel?: () => void
  onSaved: (r: Resource) => void
}) {
  const { settings } = useSession()
  const org = scope.kind === 'org' ? scope.org : ''
  const domain = settings.default_domain ? `${org}.${settings.default_domain}` : ''
  const [mode, setMode] = useAccessMode()
  const [access, setAccess] = useState(() => (e ? accessOf(e) : DEFAULT_ACCESS))
  const [advanced, setAdvanced] = useState(() => mode || needsAdvanced(access))
  const [v, setV] = useState({
    kind: (e?.type === 'tcp' || e?.type === 'udp' ? e.type : 'web') as ServiceKind,
    where: e ? showTarget(e) : '',
    label: e ? labelOf(e) : '',
    port: e?.listen_port ? String(e.listen_port) : '',
    site: e?.site ?? site ?? sites[0]?.name ?? '',
    trust: e?.insecure_skip_verify ?? false,
    serverName: e?.server_name ?? '',
    limit: String(e?.rate_limit ?? 0),
    share: e ? !!e.share_connections : true, // the API leaves out false
  })
  // Publishing works without these; whoever edits came to change something.
  const [more, setMore] = useState(!!e)
  const domains = useGet<Domain[]>(`${scope.base}/domains`)
  const resources = useGet<Resource[]>(`${scope.base}/resources`)
  // What someone chose of the address; the rest follows from the service.
  const [chosen, setChosen] = useState<Partial<Address>>({})
  const [problem, setProblem] = useState('')
  const save = useChange(
    (r: Resource) => (e ? api<Resource>('PUT', `${scope.base}/resources/${enc(e.name)}`, r) : api<Resource>('POST', `${scope.base}/resources`, r)),
    [`${scope.base}/resources`, '/checklist'],
  )
  const set = (k: 'where' | 'label' | 'port' | 'serverName') => (ev: React.ChangeEvent<HTMLInputElement>) => {
    setProblem('')
    setV({ ...v, [k]: ev.target.value })
  }

  const kind = SERVICE_KINDS.find((k) => k.id === v.kind)!
  const web = v.kind === 'web'
  const udp = v.kind === 'udp'
  const who = udp ? { ...access, signIn: false } : access
  const named = web || who.signIn // has a hostname; UDP and open TCP have a port
  const others = (resources.data ?? []).filter((r) => r.name !== e?.name)
  const short = shortName(v.label).slice(0, 59) // leaves room for a number
  const name = e ? e.name : freeName(short || 'service', others.map((r) => r.name))

  // The included domain comes first, then the verified ones. An address that
  // a service already has stays possible, also when its domain is gone.
  const options = [...(domain ? [domain] : []), ...(domains.data ?? []).filter((d) => d.verified).map((d) => d.name)]
  let now = e?.hostname ? splitHost(e.hostname, options) : undefined
  if (e?.hostname && !now) {
    const rest = e.hostname.slice(e.hostname.indexOf('.') + 1)
    options.push(rest)
    now = splitHost(e.hostname, [rest])
  }
  if (settings.any_hostname) options.push(ANY)
  const picked = chosen.domain ?? now?.domain ?? options[0] ?? ''
  const taken = others.flatMap((r) => splitHost(r.hostname ?? '', [picked])?.sub ?? [])
  const auto = picked === ANY || !short ? '' : freeName(short, taken)
  const address: Address = { sub: chosen.sub ?? now?.sub ?? auto, domain: picked }
  const hostname = joinHost({ ...address, sub: address.sub.trim().toLowerCase() })
  // Whoever pastes a whole address gets it taken apart.
  const typeSub = (text: string) => {
    setProblem('')
    const whole = picked === ANY ? undefined : splitHost(text.trim().toLowerCase(), options)
    setChosen(whole ?? { sub: text, domain: picked })
  }
  const target = parseTarget(v.where, v.kind)
  const read = typeof target === 'string' ? null : target
  const secure = web && read?.scheme === 'https'
  const unit = web ? 'requests' : udp ? 'new connections' : 'connections'
  // What the closed connection settings are set to.
  const connection = [
    v.limit === '-1' ? 'No limit per visitor.' : `Up to ${(Number(v.limit) || 6000).toLocaleString('en-US')} ${unit} a minute per visitor.`,
    web && (v.share ? 'Reuses connections.' : 'Does not reuse connections.'),
    secure && v.serverName.trim() && `Server name ${v.serverName.trim()}.`,
  ]
    .filter(Boolean)
    .join(' ')
  const siteOptions: [string, string][] = sites.map((s) => [s.name, s.name])
  if (v.site && !sites.some((s) => s.name === v.site)) siteOptions.unshift([v.site, v.site])

  const submit = () => {
    const wrong = typeof target === 'string' ? target : !v.label.trim() ? 'Give it a name.' : named && !picked ? 'Add a domain first, for its public address.' : named && !address.sub.trim() && chosen.sub === undefined && !now ? 'Fill in the first part of the public address.' : accessProblem(who)
    setProblem(wrong)
    if (wrong || !read) return
    // Start from the service as it is, so settings this form does not show
    // are kept.
    save.mutate(
      {
        ...(e ?? {}),
        name,
        label: v.label.trim(),
        type: web ? 'http' : udp ? 'udp' : 'tcp',
        site: v.site,
        target: read.target,
        ...(web ? { scheme: read.scheme } : {}),
        insecure_skip_verify: web && read.scheme === 'https' && v.trust,
        server_name: web && read.scheme === 'https' ? v.serverName.trim() : '',
        rate_limit: Number(v.limit),
        share_connections: web && v.share,
        hostname: named ? hostname : '',
        listen_port: named ? 0 : Number(v.port),
        ...accessFields(who),
      },
      { onSuccess: onSaved },
    )
  }

  return (
    <form
      className="grid gap-6"
      onSubmit={(ev) => {
        ev.preventDefault()
        submit()
      }}
    >
      {!e && (
        <fieldset>
          <legend className="mb-2 text-sm font-medium">What is it?</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {SERVICE_KINDS.map((k) => (
              <label
                key={k.id}
                className={cn(
                  'flex cursor-pointer items-start gap-3 rounded-lg border bg-card px-4 py-3 transition-colors hover:border-input has-focus-visible:ring-[3px] has-focus-visible:ring-ring/50',
                  v.kind === k.id && 'border-primary bg-accent hover:border-primary',
                )}
              >
                <input type="radio" name="service-kind" value={k.id} checked={v.kind === k.id} onChange={() => setV({ ...v, kind: k.id })} className="mt-1 size-4 shrink-0 accent-primary outline-none" />
                <span className="min-w-0 text-sm">
                  <span className="block font-medium">{k.title}</span>
                  <span className="block text-muted-foreground">{k.text}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>
      )}
      <div className={cn('grid gap-5', siteOptions.length > 1 && 'sm:grid-cols-2')}>
        <TextField
          id="service-target"
          label="Address inside your network"
          required
          placeholder={kind.example}
          help={
            read && isLoopback(read.target)
              ? 'If the connector runs in Docker, this means the container itself. Use the machine’s own address, such as 192.168.1.10.'
              : web
                ? 'What you type in the browser when you are there.'
                : 'As the connector reaches it.' + (kind.port ? ` Port ${kind.port}, unless you add another.` : '')
          }
          value={v.where}
          onChange={set('where')}
          autoFocus={!!e}
        />
        {siteOptions.length > 1 && <SelectField id="service-site" label="Network" value={v.site} onChange={(s) => setV({ ...v, site: s })} options={siteOptions} />}
      </div>
      {secure && (
        <label className="-mt-2 flex cursor-pointer items-start gap-2 text-sm">
          <Checkbox checked={v.trust} onCheckedChange={(c) => setV({ ...v, trust: c === true })} className="mt-0.5" />
          <span>
            Accept a self-signed certificate
            <span className="block text-muted-foreground">Common for a NAS, a router or a hypervisor. Also allows the older encryption that some of them need.</span>
          </span>
        </label>
      )}
      <TextField id="service-name" label="Name" required maxLength={100} placeholder={kind.name} value={v.label} onChange={set('label')} />
      {named && (
        <Field id="service-address" label="Public address">
          {picked ? (
            <>
              <div className="flex items-center gap-2">
                <Input
                  id="service-address"
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-describedby="service-address-help"
                  className="min-w-0 flex-1 basis-0"
                  placeholder={picked === ANY ? 'wiki.example.com' : 'wiki'}
                  value={address.sub}
                  onChange={(ev) => typeSub(ev.target.value)}
                />
                {picked !== ANY && <span aria-hidden>.</span>}
                <Select value={picked} onValueChange={(d) => setChosen({ ...chosen, domain: d })}>
                  <SelectTrigger aria-label="Domain" className="min-w-0 flex-1 basis-0">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {options.map((d) => (
                      <SelectItem key={d} value={d}>
                        {d === ANY ? 'Another domain' : d}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <p id="service-address-help" aria-live="polite" className="min-h-5 text-sm text-muted-foreground">
                {(address.sub.trim() || chosen.sub !== undefined || now) && hostname && (
                  <>
                    {web ? 'Opens at ' : 'Reached at '}
                    <Mono className="break-all text-foreground">{hostname}</Mono>
                  </>
                )}
              </p>
            </>
          ) : (
            <p className="text-sm text-muted-foreground">
              {domains.isPending ? (
                'Loading your domains…'
              ) : (
                <>
                  It needs a domain of yours. Add and verify one under{' '}
                  <Link to={`${scope.base}/domains`} className="text-primary underline-offset-4 hover:underline">
                    Domains
                  </Link>
                  .
                </>
              )}
            </p>
          )}
        </Field>
      )}
      {!named && (
        <TextField
          id="service-port"
          label={udp ? 'UDP port on the edges' : 'Port on the edges'}
          type="number"
          required
          min={1}
          max={65535}
          inputMode="numeric"
          help={(udp ? 'It gets an open port on every edge.' : 'Without sign-in, it gets an open port on every edge.') + ' Open it in the edge’s firewall too, and in the Compose file if the edge runs in Docker.'}
          value={v.port}
          onChange={set('port')}
        />
      )}
      {e?.hostname && e.hostname !== (named ? hostname : '') && <p className="-mt-3 text-sm text-muted-foreground">Signed-in users sign in again on the new address. Links to {e.hostname} stop working.</p>}
      <section aria-labelledby="service-access" className="rounded-lg border bg-card p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <h3 id="service-access" className="font-semibold">
            {udp ? 'Who can reach it' : 'Who can open it'}
          </h3>
          {!udp && (
            <ModeToggle
              advanced={advanced}
              onChange={(a) => {
                setAdvanced(a)
                setMode(a)
              }}
            />
          )}
        </div>
        <AccessFields
          scope={scope}
          value={who}
          onChange={(a) => {
            setProblem('')
            setAccess(a)
          }}
          advanced={advanced && !udp}
          noSignIn={udp}
        />
      </section>
      <section aria-labelledby="service-connection" className="rounded-lg border bg-card">
        <h3>
          <button
            type="button"
            aria-expanded={more}
            onClick={() => setMore(!more)}
            className="flex w-full items-center justify-between gap-4 rounded-lg p-5 text-left focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
          >
            <span className="min-w-0">
              <span id="service-connection" className="block font-semibold">
                Connection settings
              </span>
              {!more && <span className="mt-1 block text-sm break-words text-muted-foreground">{connection}</span>}
            </span>
            <ChevronDown aria-hidden className={cn('size-4 shrink-0 text-muted-foreground', more && 'rotate-180')} />
          </button>
        </h3>
        {more && (
          <div className="grid gap-5 px-5 pb-5">
            <SelectField
              id="service-limit"
              label="Limit per visitor"
              help="Stops one person or script from flooding the service. Raise it for an app that says too many requests."
              value={v.limit}
              onChange={(limit) => setV({ ...v, limit })}
              options={limitOptions(e?.rate_limit ?? 0, unit)}
            />
            {web && (
              <label className="flex cursor-pointer items-start gap-2 text-sm">
                <Checkbox checked={v.share} onCheckedChange={(c) => setV({ ...v, share: c === true })} className="mt-0.5" />
                <span>
                  Reuse connections
                  <span className="block text-muted-foreground">Share connections between visitors and your app.</span>
                </span>
              </label>
            )}
            {secure && (
              <TextField
                id="service-server-name"
                label="Server name (optional)"
                placeholder="nas.local"
                maxLength={253}
                help="Only for a server that asks for a particular name in the TLS handshake. Empty works for most."
                value={v.serverName}
                onChange={set('serverName')}
              />
            )}
          </div>
        )}
      </section>
      <div>
        <ActionError error={problem ? new Error(problem) : save.error} />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={save.isPending || resources.isPending}>
            {save.isPending && <Loader2 className="animate-spin" />}
            {e ? 'Save changes' : 'Publish'}
          </Button>
          {onCancel && (
            <Button type="button" variant="ghost" onClick={onCancel}>
              Cancel
            </Button>
          )}
        </div>
      </div>
    </form>
  )
}
