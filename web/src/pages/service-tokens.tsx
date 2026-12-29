import { useState } from 'react'
import { Link } from 'react-router'
import { Plus } from 'lucide-react'
import type { Resource, ServiceToken } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Ago, Confirm, EmptyState, FormPanel, Loadable, Mono, NAME_HELP, NAME_PATTERN, PageHeader, SecretPanel, SelectField, Sub, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { never } from '@/lib/format'
import { labelOf } from '@/lib/services'
import { useSession } from '@/lib/session'

// tokenResources lists the resources whose own rule lets a token in.
function tokenResources(resources: Resource[] | undefined, name: string) {
  return (resources ?? []).filter((r) => r.allow_service_tokens?.includes(name)).map(labelOf)
}

export function ServiceTokensPage({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const path = `${scope.base}/service-tokens`
  const tokens = useGet<ServiceToken[]>(path)
  const resources = useGet<Resource[]>(`${scope.base}/resources`)
  const [adding, setAdding] = useState(false)
  const [created, setCreated] = useState<ServiceToken | null>(null)
  const remove = useChange((name: string) => api('DELETE', `${path}/${enc(name)}`), [path])
  const edit = can(me, 'operator')
  const host = (resources.data ?? []).find((r) => r.access === 'sso' && r.allow_service_tokens?.includes(created?.name ?? ''))?.hostname
  return (
    <>
      <PageHeader
        title="Service tokens"
        description="For scripts, monitoring and other machines that call apps behind single sign-on. A token gets in only where a resource or a policy allows it."
      >
        {edit && !adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            New service token
          </Button>
        )}
      </PageHeader>
      {adding && (
        <NewServiceToken
          path={path}
          onClose={() => setAdding(false)}
          onCreated={(t) => {
            setCreated(t)
            setAdding(false)
          }}
        />
      )}
      {created && (
        <SecretPanel
          title={`Service token ${created.name}`}
          description={
            <>
              Copy it now: it is not shown again. Send it in the X-St-Service-Token header, or as a bearer token. Then allow it on a resource, or name{' '}
              <span className="font-mono">ServiceToken::"{created.name}"</span> in a policy.
            </>
          }
          lines={[created.token ?? '', `curl -H "X-St-Service-Token: ${created.token}" https://${host ?? 'app.example.com'}/`]}
          onDone={() => setCreated(null)}
        />
      )}
      <Loadable query={tokens} cols={5}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No service tokens">Create one for each script or machine, so you can see and revoke each on its own.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Token</TableHead>
                  <TableHead>Allowed on</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead>Last used</TableHead>
                  {edit && (
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((t) => {
                  const on = tokenResources(resources.data, t.name)
                  const expired = !never(t.expires_at) && new Date(t.expires_at!) <= new Date()
                  return (
                    <TableRow key={t.id} className={t.id === created?.id ? 'bg-accent/60' : undefined}>
                      <TableCell>
                        <Mono className="font-medium">{t.name}</Mono>
                      </TableCell>
                      <TableCell className="whitespace-normal">
                        {on.length ? on.join(', ') : <span className="text-muted-foreground">No resource lists it</span>}
                        <Sub>
                          <Link to={`${scope.base}/policies`} className="underline-offset-4 hover:underline">
                            Policies
                          </Link>{' '}
                          can allow more
                        </Sub>
                      </TableCell>
                      <TableCell className={expired ? 'text-destructive' : undefined}>
                        {never(t.expires_at) ? 'Never' : expired ? 'Expired' : <Ago t={t.expires_at} />}
                      </TableCell>
                      <TableCell>{never(t.last_used) ? <span className="text-muted-foreground">Not yet</span> : <Ago t={t.last_used} />}</TableCell>
                      {edit && (
                        <TableCell className="text-right">
                          <Confirm
                            title={`Delete ${t.name}?`}
                            description="Edges refuse it within a second. Anything still using it stops working."
                            confirm="Delete token"
                            onConfirm={() => remove.mutateAsync(t.name)}
                          >
                            <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Delete service token ${t.name}`}>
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
    </>
  )
}

function NewServiceToken({ path, onClose, onCreated }: { path: string; onClose: () => void; onCreated: (t: ServiceToken) => void }) {
  const [name, setName] = useState('')
  const [ttl, setTTL] = useState('8760h')
  const create = useChange((t: Partial<ServiceToken>) => api<ServiceToken>('POST', path, t), [path])
  return (
    <FormPanel
      title="New service token"
      submit="Create token"
      pending={create.isPending}
      error={create.error}
      onCancel={onClose}
      onSubmit={() => create.mutate({ name, ttl: ttl === 'never' ? undefined : ttl }, { onSuccess: onCreated })}
    >
      <TextField id="svt-name" label="Name" required pattern={NAME_PATTERN} placeholder="uptime-monitor" help={NAME_HELP + ' Policies refer to it by this name.'} value={name} onChange={(e) => setName(e.target.value)} autoFocus />
      <SelectField
        id="svt-ttl"
        label="Expires"
        value={ttl}
        onChange={setTTL}
        options={[
          ['720h', 'In 30 days'],
          ['2160h', 'In 90 days'],
          ['8760h', 'In a year'],
          ['never', 'Never'],
        ]}
      />
    </FormPanel>
  )
}
