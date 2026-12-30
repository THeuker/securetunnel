import { Fragment, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { AlertCircle, Loader2 } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import type { Policy, PolicyTemplate, PolicyTest, PolicyTestResult, Resource, ServiceToken } from '@/api/types.gen'
import type { Scope } from '@/App'
import { CedarEditor } from '@/components/cedar-editor'
import { ActionError, Confirm, EmptyState, Field, Loadable, Mono, NAME_HELP, NAME_PATTERN, SelectField, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { api, can, enc, list, useChange, useGet } from '@/lib/api'
import { labelOf } from '@/lib/services'
import { useSession } from '@/lib/session'
import { cn } from '@/lib/utils'

const EXAMPLE = '// Contractors may read, not write, anywhere.\nforbid (principal in Group::"contractors", action, resource)\nwhen { context.method != "GET" && context.method != "HEAD" };'

// Policies is the Advanced side of the Access page.
export function Policies({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const selected = useParams()['*'] || ''
  const policies = useGet<Policy[]>(`${scope.base}/policies`)
  const resources = useGet<Resource[]>(`${scope.base}/resources`)
  const [draft, setDraft] = useState<{ name: string; text: string } | null>(null)
  const link = (name: string) => `${scope.base}/policies/${enc(name)}`
  return (
    <>
      <Loadable query={policies} cols={3}>
        {(ps) => {
          const all = ps ?? []
          const current = all.find((p) => p.name === selected)
          const isNew = selected === '+new' && can(me, 'operator')
          return (
            <div className="grid items-start gap-8 lg:grid-cols-[18rem_minmax(0,1fr)]">
              <nav aria-label="Policies">
                {all.length ? (
                  <ul className="divide-y overflow-hidden rounded-lg border">
                    {all.map((p) => (
                      <li key={p.name}>
                        <Link
                          to={link(p.name)}
                          aria-current={p.name === selected ? 'true' : undefined}
                          className={cn('block px-4 py-3 transition-colors hover:bg-muted', p.name === selected && 'bg-accent hover:bg-accent')}
                        >
                          <Mono className="font-medium">{p.name}</Mono>
                          {p.error ? (
                            <span className="block truncate text-xs text-destructive">{p.disabled ? 'Off, and invalid' : 'Invalid: blocks sign-in'}</span>
                          ) : (
                            <span className="block truncate text-xs text-muted-foreground">{p.disabled ? 'Off' : p.description || 'On'}</span>
                          )}
                        </Link>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <EmptyState title="No policies yet">Resources follow their own rules until you add one.</EmptyState>
                )}
              </nav>
              <div className="min-w-0 space-y-10">
                {isNew || current ? (
                  <Editor key={selected} scope={scope} policy={current ?? null} onDraft={setDraft} />
                ) : (
                  <EmptyState title={all.length ? 'Pick a policy to read or change it' : 'Write your first policy'}>Or try a request against the policies in force below.</EmptyState>
                )}
                <DryRun scope={scope} resources={(resources.data ?? []).filter((r) => r.type === 'http' && r.access !== 'public')} draft={isNew || current ? draft : null} />
                <Names resources={(resources.data ?? []).filter((r) => r.access !== 'public')} />
                <Schema />
              </div>
            </div>
          )
        }}
      </Loadable>
    </>
  )
}

function Editor({ scope, policy, onDraft }: { scope: Scope; policy: Policy | null; onDraft: (d: { name: string; text: string }) => void }) {
  const { me } = useSession()
  const navigate = useNavigate()
  const edit = can(me, 'operator')
  const [name, setName] = useState('')
  const [description, setDescription] = useState(policy?.description ?? '')
  const [text, setText] = useState(policy?.text ?? EXAMPLE)
  const [off, setOff] = useState(policy?.disabled ?? false)
  const save = useChange(
    (p: { name: string; body: Partial<Policy> }) => api('PUT', `${scope.base}/policies/${enc(p.name)}`, p.body),
    [`${scope.base}/policies`],
  )
  const remove = useChange((n: string) => api('DELETE', `${scope.base}/policies/${enc(n)}`), [`${scope.base}/policies`])
  const policyName = policy?.name ?? name
  const draft = (t: string) => {
    setText(t)
    onDraft({ name: policyName || 'draft', text: t })
  }
  return (
    <form
      className="rounded-lg bg-muted p-5"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate(
          { name: policyName, body: { text, description, disabled: off } },
          { onSuccess: () => !policy && navigate(`${scope.base}/policies/${enc(name)}`) },
        )
      }}
    >
      <h3 className="mb-4 font-semibold">{policy ? <Mono className="text-base">{policy.name}</Mono> : 'New policy'}</h3>
      {policy?.error && (
        <Alert variant="destructive" className="mb-4">
          <AlertCircle />
          <AlertTitle>{policy.disabled ? 'This policy no longer validates' : 'This policy no longer validates, so this organization’s apps refuse everyone'}</AlertTitle>
          <AlertDescription>
            <p className="font-mono text-xs break-words">{policy.error}</p>
            <p>Fix and save it, or turn it off.</p>
          </AlertDescription>
        </Alert>
      )}
      <div className="grid gap-4">
        {!policy && (
          <TextField id="policy-name" label="Name" required pattern={NAME_PATTERN} help={NAME_HELP} placeholder="contractors-read-only" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        )}
        <TextField id="policy-description" label="Description" value={description} onChange={(e) => setDescription(e.target.value)} readOnly={!edit} />
        <Field id="policy-text" label="Cedar">
          <CedarEditor id="policy-text" label="Cedar policy" value={text} onChange={draft} readOnly={!edit} />
        </Field>
        <div className="flex items-center gap-2">
          <Checkbox id="policy-off" checked={off} onCheckedChange={(c) => setOff(c === true)} disabled={!edit} />
          <Label htmlFor="policy-off" className="font-normal">
            Off (kept, but not applied)
          </Label>
        </div>
      </div>
      {edit && (
        <>
          <div className="mt-4">
            <ActionError error={save.error ?? remove.error} />
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {policy ? 'Save changes' : 'Save policy'}
            </Button>
            {policy && (
              <Confirm
                title={`Delete ${policy.name}?`}
                description="Edges stop applying it within a second."
                confirm="Delete policy"
                onConfirm={() => remove.mutateAsync(policy.name).then(() => navigate(`${scope.base}/policies`))}
              >
                <Button type="button" variant="ghost" className="text-destructive hover:text-destructive">
                  Delete
                </Button>
              </Confirm>
            )}
            {save.isSuccess && <span className="self-center text-sm text-success">Saved. Edges apply it within a second.</span>}
          </div>
        </>
      )}
    </form>
  )
}

// DryRun asks how a request would be decided, with the draft of a policy or
// of a template.
export function DryRun({ scope, resources, draft, template }: { scope: Scope; resources: Resource[]; draft: { name: string; text: string } | null; template?: PolicyTemplate }) {
  const { me } = useSession()
  const [v, setV] = useState({ resource: resources[0]?.name ?? '', who: 'user', token: '', email: '', guest: false, groups: '', method: 'GET', path: '/', ip: '', useDraft: true })
  const tokens = useGet<ServiceToken[]>(`${scope.base}/service-tokens`)
  const tokenNames = (tokens.data ?? []).map((t) => t.name)
  const token = v.token || tokenNames[0] || ''
  const asToken = v.who === 'token' && !!token
  const test = useChange((t: PolicyTest) => api<PolicyTestResult>('POST', `${scope.base}/policies/test`, t), [])
  const resource = v.resource || resources[0]?.name || ''
  return (
    <section aria-labelledby="dry-run">
      <h3 id="dry-run" className="mb-3 font-semibold">
        Try a request
      </h3>
      {!resources.length ? (
        <p className="text-sm text-muted-foreground">Policies apply to resources with single sign-on. Add one to try requests here.</p>
      ) : (
        <form
          className="rounded-lg border p-5"
          onSubmit={(e) => {
            e.preventDefault()
            const t: PolicyTest = asToken
              ? { resource, service_token: token, method: v.method || 'GET', path: v.path || '/' }
              : { resource, email: v.email, guest: v.guest, groups: list(v.groups), method: v.method || 'GET', path: v.path || '/' }
            if (v.ip) t.ip = v.ip
            if (draft && v.useDraft && can(me, 'operator')) t.with_policies = [{ name: draft.name, text: draft.text } as Policy]
            if (template) t.with_template = template
            test.mutate(t)
          }}
        >
          <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,12rem),1fr))] gap-4">
            <SelectField id="try-resource" label="Resource" value={resource} onChange={(r) => setV({ ...v, resource: r })} options={resources.map((r) => [r.name, `${labelOf(r)} (${r.hostname})`])} />
            {tokenNames.length > 0 && (
              <SelectField id="try-who" label="As" value={v.who} onChange={(who) => setV({ ...v, who })} options={[['user', 'A user'], ['token', 'A service token']]} />
            )}
            {asToken ? (
              <SelectField id="try-token" label="Service token" value={token} onChange={(t) => setV({ ...v, token: t })} options={tokenNames.map((n) => [n, n])} />
            ) : (
              <>
                <TextField id="try-email" label="User email" type="email" required placeholder="ana@example.com" value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} />
                <TextField id="try-groups" label="Groups" placeholder="staff, contractors" value={v.groups} onChange={(e) => setV({ ...v, groups: e.target.value })} />
              </>
            )}
            <TextField id="try-method" label="Method" value={v.method} onChange={(e) => setV({ ...v, method: e.target.value })} />
            <TextField id="try-path" label="Path" value={v.path} onChange={(e) => setV({ ...v, path: e.target.value })} />
            <TextField id="try-ip" label="Client address" placeholder="192.0.2.10" value={v.ip} onChange={(e) => setV({ ...v, ip: e.target.value })} />
          </div>
          {!asToken && (
            <div className="mt-4 flex items-center gap-2">
              <Checkbox id="try-guest" checked={v.guest} onCheckedChange={(c) => setV({ ...v, guest: c === true })} />
              <Label htmlFor="try-guest" className="font-normal">
                Signs in as a guest
              </Label>
            </div>
          )}
          {draft && can(me, 'operator') && (
            <div className="mt-4 flex items-center gap-2">
              <Checkbox id="try-draft" checked={v.useDraft} onCheckedChange={(c) => setV({ ...v, useDraft: c === true })} />
              <Label htmlFor="try-draft" className="font-normal">
                Include my unsaved edits
              </Label>
            </div>
          )}
          <div className="mt-4">
            <ActionError error={test.error} />
          </div>
          <Button type="submit" variant="secondary" className="mt-2" disabled={test.isPending}>
            {test.isPending && <Loader2 className="animate-spin" />}
            Try it
          </Button>
          <div aria-live="polite">
            {test.data && (
              <div className="mt-5 border-t pt-5">
                <p className={cn('text-2xl font-semibold tracking-tight', test.data.allowed ? 'text-success' : 'text-destructive')}>{test.data.allowed ? 'Allowed' : 'Denied'}</p>
                <p className="mt-1 text-sm text-muted-foreground">{test.data.policies?.length ? 'Decided by:' : test.data.allowed ? '' : 'No permit matched.'}</p>
                {!!test.data.policies?.length && (
                  <ul className="mt-1 list-disc pl-5 text-sm">
                    {test.data.policies.map((p) => (
                      <li key={p}>
                        <Mono>{p}</Mono>
                      </li>
                    ))}
                  </ul>
                )}
                {!!test.data.errors?.length && (
                  <ul className="mt-2 list-disc pl-5 text-sm text-destructive">
                    {test.data.errors.map((x) => (
                      <li key={x}>{x}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        </form>
      )}
    </section>
  )
}

// Names is the one place that shows the fixed names of services: a policy
// needs them.
function Names({ resources }: { resources: Resource[] }) {
  if (!resources.length) return null
  return (
    <details>
      <summary className="cursor-pointer text-sm font-medium underline-offset-4 hover:underline">Show how policies name your services</summary>
      <dl className="mt-3 grid grid-cols-[minmax(0,max-content)_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
        {resources.map((r) => (
          <Fragment key={r.name}>
            <dt className="break-words">{labelOf(r)}</dt>
            <dd>
              <Mono className="break-all">{`Resource::"${r.name}"`}</Mono>
            </dd>
          </Fragment>
        ))}
      </dl>
    </details>
  )
}

function Schema() {
  const [open, setOpen] = useState(false)
  const schema = useGet<string>(open ? '/policy-schema' : null)
  return (
    <details onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary className="cursor-pointer text-sm font-medium underline-offset-4 hover:underline">Show the Cedar schema</summary>
      <pre className="mt-3 max-h-[28rem] overflow-auto rounded-lg bg-graphite p-5 font-mono text-[0.8125rem] text-graphite-foreground">
        {schema.isPending ? 'Loading…' : schema.isError ? schema.error.message : schema.data}
      </pre>
    </details>
  )
}
