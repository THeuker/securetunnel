import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { Loader2, Plus } from 'lucide-react'
import type { Policy, Resource } from '@/api/types.gen'
import type { Scope } from '@/App'
import { AccessFields, ModeToggle, useAccessMode } from '@/components/access-fields'
import { ActionError, EmptyState, Loadable, Mono, PageHeader, Sub } from '@/components/common'
import { ProviderRules } from '@/components/provider-rules'
import { Button } from '@/components/ui/button'
import { accessFields, accessOf, accessProblem, describeAccess, needsAdvanced } from '@/lib/access'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { labelOf } from '@/lib/services'
import { useSession } from '@/lib/session'
import { Policies } from '@/pages/policies'

// AccessPage answers who can open what. Simple lists every service with its
// own rule; Advanced holds the Cedar policies on top of those.
export function AccessPage({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const [mode, setMode] = useAccessMode()
  const [simple, setSimple] = useState(false)
  const selected = useParams()['*'] || ''
  // A link to a policy opens it, whatever this browser usually shows.
  const advanced = mode || (!!selected && !simple)
  return (
    <>
      <PageHeader title="Access" description={advanced ? 'Policies on top of what each service sets itself. A request needs a permit and no forbid.' : 'Who can open each of your services, and from where.'}>
        <ModeToggle
          advanced={advanced}
          onChange={(a) => {
            setSimple(!a)
            setMode(a)
          }}
        />
        {advanced && can(me, 'operator') && (
          <Button variant="outline" asChild>
            <Link to={`${scope.base}/policies/+new`}>
              <Plus />
              New policy
            </Link>
          </Button>
        )}
      </PageHeader>
      <ProviderRules scope={scope} cedar={advanced} />
      {advanced ? (
        <Policies scope={scope} />
      ) : (
        <Services
          scope={scope}
          toAdvanced={() => {
            setSimple(false)
            setMode(true)
          }}
        />
      )}
    </>
  )
}

function Services({ scope, toAdvanced }: { scope: Scope; toAdvanced: () => void }) {
  const { me } = useSession()
  const resources = useGet<Resource[]>(`${scope.base}/resources`)
  const policies = useGet<Policy[]>(`${scope.base}/policies`)
  const [open, setOpen] = useState('')
  const on = (policies.data ?? []).filter((p) => !p.disabled)
  const broken = on.some((p) => p.error)
  const edit = can(me, 'operator')
  return (
    <>
      {on.length > 0 && (
        <p className={'mb-6 rounded-lg border p-4 text-sm ' + (broken ? 'border-destructive/40 text-destructive' : 'text-muted-foreground')}>
          {broken
            ? 'A policy no longer validates, so services with sign-in refuse everyone. '
            : `${on.length === 1 ? 'One policy also applies' : `${on.length} policies also apply`}, and can let more people in or keep some out. `}
          <Button variant="link" className="h-auto p-0" onClick={toAdvanced}>
            {broken ? 'Fix it in Advanced' : 'See them in Advanced'}
          </Button>
        </p>
      )}
      <Loadable query={resources} cols={3}>
        {(rs) =>
          !rs?.length ? (
            <EmptyState
              title="Nothing published yet"
              action={
                edit && (
                  <Button asChild>
                    <Link to={`${scope.base}/publish`}>Publish your first service</Link>
                  </Button>
                )
              }
            >
              Each service you publish shows here, with who can open it.
            </EmptyState>
          ) : (
            <ul className="divide-y rounded-lg border">
              {rs.map((r) => {
                const { who, from } = describeAccess(r)
                return (
                  <li key={r.name} className="p-4">
                    <div className="flex flex-wrap items-start gap-x-6 gap-y-2">
                      <div className="min-w-0 flex-1 basis-52">
                        <p className="font-medium">{labelOf(r)}</p>
                        <Mono className="text-muted-foreground">{r.hostname || `${r.type === 'udp' ? 'udp ' : ''}:${r.listen_port}`}</Mono>
                      </div>
                      <div className="min-w-0 flex-1 basis-52 text-sm">
                        <p className={r.access === 'public' && !r.allow_ips?.length ? 'text-destructive' : undefined}>{who}</p>
                        <Sub>{from}</Sub>
                      </div>
                      {edit && (
                        <Button variant="outline" size="sm" className={open === r.name ? 'invisible' : undefined} aria-label={`Change who can open ${labelOf(r)}`} onClick={() => setOpen(r.name)}>
                          Change
                        </Button>
                      )}
                    </div>
                    {open === r.name && <Change scope={scope} resource={r} onClose={() => setOpen('')} />}
                  </li>
                )
              })}
            </ul>
          )
        }
      </Loadable>
    </>
  )
}

function Change({ scope, resource: r, onClose }: { scope: Scope; resource: Resource; onClose: () => void }) {
  const [v, setV] = useState(() => accessOf(r))
  const [advanced, setAdvanced] = useState(() => needsAdvanced(v))
  const [problem, setProblem] = useState('')
  const save = useChange((b: Resource) => api('PUT', `${scope.base}/resources/${enc(r.name)}`, b), [`${scope.base}/resources`])
  return (
    <form
      aria-label={`Who can open ${labelOf(r)}`}
      className="mt-4 max-w-2xl rounded-lg bg-muted p-5"
      onSubmit={(e) => {
        e.preventDefault()
        const wrong = accessProblem(v)
        setProblem(wrong)
        if (!wrong) save.mutate({ ...r, ...accessFields(v) }, { onSuccess: onClose })
      }}
    >
      <AccessFields
        scope={scope}
        value={v}
        onChange={(a) => {
          setProblem('')
          setV(a)
        }}
        advanced={advanced}
        signInFixed={r.type === 'tcp'}
        noSignIn={r.type === 'udp'}
      />
      <div className="mt-5">
        <ActionError error={problem ? new Error(problem) : save.error} />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={save.isPending}>
            {save.isPending && <Loader2 className="animate-spin" />}
            Save
          </Button>
          <Button type="button" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          {!advanced && (
            <Button type="button" variant="link" onClick={() => setAdvanced(true)}>
              Groups and service tokens
            </Button>
          )}
        </div>
      </div>
    </form>
  )
}
