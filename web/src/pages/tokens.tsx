import { useState } from 'react'
import { Plus } from 'lucide-react'
import type { APIToken, Role } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Ago, Confirm, EmptyState, FormPanel, Loadable, PageHeader, SecretPanel, SelectField, Sub, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { RANK, ROLES, api, enc, roleLabel, useChange, useGet } from '@/lib/api'
import { never } from '@/lib/format'
import { useSession } from '@/lib/session'

export function TokensPage({ scope }: { scope: Scope }) {
  const path = scope.kind === 'org' ? `${scope.base}/tokens` : '/tokens'
  const tokens = useGet<APIToken[]>(path)
  const [adding, setAdding] = useState(false)
  const [created, setCreated] = useState<APIToken | null>(null)
  const remove = useChange((id: string) => api('DELETE', `${path}/${enc(id)}`), [path])
  return (
    <>
      <PageHeader title="API tokens" description={scope.kind === 'org' ? 'For scripts and tools that manage this organization.' : 'For automation across every organization.'}>
        {!adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            New token
          </Button>
        )}
      </PageHeader>
      {adding && (
        <NewToken
          path={path}
          onClose={() => setAdding(false)}
          onCreated={(t) => {
            setCreated(t)
            setAdding(false)
          }}
        />
      )}
      {created && <SecretPanel title={`Token ${created.name}`} description="Copy it now: it is not shown again. Send it as a bearer token." lines={[created.token ?? '']} onDone={() => setCreated(null)} />}
      <Loadable query={tokens} cols={5}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No tokens">Create one for each script or tool, with the least role it needs.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Token</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead>Last used</TableHead>
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((t) => (
                  <TableRow key={t.id} className={t.id === created?.id ? 'bg-accent/60' : undefined}>
                    <TableCell>
                      <span className="font-medium">{t.name}</span>
                      {t.admin && <Sub>Personal, acts as {t.admin}</Sub>}
                    </TableCell>
                    <TableCell>{t.admin ? <span className="text-muted-foreground">Their role</span> : roleLabel(t.role ?? '')}</TableCell>
                    <TableCell>{never(t.expires_at) ? 'Never' : <Ago t={t.expires_at} />}</TableCell>
                    <TableCell>
                      <Ago t={t.last_used} />
                    </TableCell>
                    <TableCell className="text-right">
                      <Confirm title={`Delete ${t.name}?`} description="Anything still using it gets refused from now on." confirm="Delete token" onConfirm={() => remove.mutateAsync(t.id)}>
                        <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Delete token ${t.name}`}>
                          Delete
                        </Button>
                      </Confirm>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )
        }
      </Loadable>
    </>
  )
}

function NewToken({ path, onClose, onCreated }: { path: string; onClose: () => void; onCreated: (t: APIToken) => void }) {
  const { me } = useSession()
  const roles = ROLES.filter((r) => RANK[r] <= RANK[me.role as Role])
  const [name, setName] = useState('')
  const [role, setRole] = useState('viewer')
  const [ttl, setTTL] = useState('2160h')
  const create = useChange((t: Partial<APIToken>) => api<APIToken>('POST', path, t), [path])
  return (
    <FormPanel
      title="New API token"
      submit="Create token"
      pending={create.isPending}
      error={create.error}
      onCancel={onClose}
      onSubmit={() => create.mutate({ name, role, ttl: ttl === 'never' ? undefined : ttl }, { onSuccess: onCreated })}
    >
      <TextField id="token-name" label="Name" required placeholder="terraform" help="What uses it, so you know what breaks if you delete it." value={name} onChange={(e) => setName(e.target.value)} autoFocus />
      <SelectField id="token-role" label="Role" value={role} onChange={setRole} options={roles.map((r) => [r, roleLabel(r)])} />
      <SelectField
        id="token-ttl"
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
