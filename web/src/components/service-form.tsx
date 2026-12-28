import { useState } from 'react'
import { Loader2 } from 'lucide-react'
import type { Resource, Site } from '@/api/types.gen'
import type { Scope } from '@/App'
import { AccessFields, ModeToggle, useAccessMode } from '@/components/access-fields'
import { ActionError, Mono, SelectField, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { accessFields, accessOf, accessProblem, DEFAULT_ACCESS, needsAdvanced } from '@/lib/access'
import { api, enc, useChange } from '@/lib/api'
import { shortName } from '@/lib/names'
import { useSession } from '@/lib/session'
import { isLoopback, parseTarget, SERVICE_KINDS, showTarget, type ServiceKind } from '@/lib/target'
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

// ServiceForm publishes a service or, given one, edits it. A service keeps
// its name and type: policies refer to it by name, and the type decides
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
    name: e?.name ?? '',
    hostname: e?.hostname ?? '',
    port: e?.listen_port ? String(e.listen_port) : '',
    site: e?.site ?? site ?? sites[0]?.name ?? '',
    trust: e?.insecure_skip_verify ?? false,
    serverName: e?.server_name ?? '',
    limit: String(e?.rate_limit ?? 0),
  })
  const [ownHost, setOwnHost] = useState(!!e || !domain)
  const [problem, setProblem] = useState('')
  const save = useChange(
    (r: Resource) => (e ? api<Resource>('PUT', `${scope.base}/resources/${enc(e.name)}`, r) : api<Resource>('POST', `${scope.base}/resources`, r)),
    [`${scope.base}/resources`, '/checklist'],
  )
  const set = (k: 'where' | 'name' | 'hostname' | 'port' | 'serverName') => (ev: React.ChangeEvent<HTMLInputElement>) => {
    setProblem('')
    setV({ ...v, [k]: ev.target.value })
  }

  const kind = SERVICE_KINDS.find((k) => k.id === v.kind)!
  const web = v.kind === 'web'
  const udp = v.kind === 'udp'
  const who = udp ? { ...access, signIn: false } : access
  const named = web || who.signIn // has a hostname; UDP and open TCP have a port
  const name = e ? e.name : shortName(v.name)
  const hostname = ownHost ? v.hostname.trim().toLowerCase() : `${name || 'name'}.${domain}`
  const target = parseTarget(v.where, v.kind)
  const read = typeof target === 'string' ? null : target
  const siteOptions: [string, string][] = sites.map((s) => [s.name, s.name])
  if (v.site && !sites.some((s) => s.name === v.site)) siteOptions.unshift([v.site, v.site])

  const submit = () => {
    const wrong = typeof target === 'string' ? target : !name ? 'Give it a name with letters or digits.' : accessProblem(who)
    setProblem(wrong)
    if (wrong || !read) return
    // Start from the service as it is, so settings this form does not show
    // are kept.
    save.mutate(
      {
        ...(e ?? {}),
        name,
        type: web ? 'http' : udp ? 'udp' : 'tcp',
        site: v.site,
        target: read.target,
        ...(web ? { scheme: read.scheme } : {}),
        insecure_skip_verify: web && read.scheme === 'https' && v.trust,
        server_name: web && read.scheme === 'https' ? v.serverName.trim() : '',
        rate_limit: Number(v.limit),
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
      {web && read?.scheme === 'https' && (
        <label className="-mt-2 flex cursor-pointer items-start gap-2 text-sm">
          <Checkbox checked={v.trust} onCheckedChange={(c) => setV({ ...v, trust: c === true })} className="mt-0.5" />
          <span>
            Accept a self-signed certificate
            <span className="block text-muted-foreground">Common for a NAS, a router or a hypervisor. Also allows the older encryption that some of them need.</span>
          </span>
        </label>
      )}
      {e && web && read?.scheme === 'https' && (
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
      <div className="grid gap-2">
        <TextField
          id="service-name"
          label="Name"
          required
          readOnly={!!e}
          disabled={!!e}
          maxLength={63}
          placeholder={kind.name}
          help={e ? 'Fixed, because policies refer to it by name.' : undefined}
          value={v.name}
          onChange={set('name')}
        />
        {named && !ownHost && (
          <p className="text-sm text-muted-foreground" aria-live="polite">
            {web ? 'Opens at ' : 'Reached at '}
            <Mono className="text-foreground">{hostname}</Mono>{' '}
            <Button
              type="button"
              variant="link"
              className="h-auto p-0"
              onClick={() => {
                setV({ ...v, hostname: name ? hostname : '' })
                setOwnHost(true)
              }}
            >
              Use another address
            </Button>
          </p>
        )}
      </div>
      {named && ownHost && (
        <TextField
          id="service-hostname"
          label="Public address"
          required
          placeholder={`wiki.${domain || 'example.com'}`}
          help={domain ? `Under ${domain}, or a domain you verified under Domains.` : 'Under a domain you verified under Domains.'}
          value={v.hostname}
          onChange={set('hostname')}
        />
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
      {(e || advanced) && (
        <SelectField
          id="service-limit"
          label="Limit per visitor"
          help="Stops one person or script from flooding the service. Raise it for an app that says too many requests."
          value={v.limit}
          onChange={(limit) => setV({ ...v, limit })}
          options={limitOptions(e?.rate_limit ?? 0, web ? 'requests' : udp ? 'new connections' : 'connections')}
        />
      )}
      {e?.hostname && e.hostname !== (named ? hostname : '') && <p className="text-sm text-muted-foreground">Signed-in users sign in again on the new address. Links to {e.hostname} stop working.</p>}
      <div>
        <ActionError error={problem ? new Error(problem) : save.error} />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={save.isPending}>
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
