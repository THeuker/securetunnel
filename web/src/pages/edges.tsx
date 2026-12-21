import { useState } from 'react'
import { Plus } from 'lucide-react'
import type { Edge, EnrollmentToken } from '@/api/types.gen'
import { Ago, ConfigState, Confirm, EmptyState, FormPanel, Loadable, NAME_HELP, NAME_PATTERN, PageHeader, SecretPanel, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { absolute } from '@/lib/format'
import { useSession } from '@/lib/session'
import { enrollCommands } from '@/pages/sites'

export function EdgesPage() {
  const { me, settings } = useSession()
  const edges = useGet<Edge[]>('/edges')
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [token, setToken] = useState<EnrollmentToken | null>(null)
  const create = useChange((n: string) => api<EnrollmentToken>('POST', '/edges/enrollment-tokens', { name: n }), [])
  const revoke = useChange((n: string) => api('DELETE', `/edges/${enc(n)}`), ['/edges'])
  const admin = can(me, 'admin')
  return (
    <>
      <PageHeader title="Edges" description="The public servers that terminate TLS, sign people in and carry traffic to connectors.">
        {admin && !adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            New edge
          </Button>
        )}
      </PageHeader>
      {adding && (
        <FormPanel
          title="Enroll an edge"
          submit="Create enrollment token"
          pending={create.isPending}
          error={create.error}
          onCancel={() => setAdding(false)}
          onSubmit={() =>
            create.mutate(name, {
              onSuccess: (t) => {
                setToken(t)
                setAdding(false)
                setName('')
              },
            })
          }
        >
          <TextField id="edge-name" label="Edge name" required pattern={NAME_PATTERN} help={NAME_HELP} placeholder="ams-1" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        </FormPanel>
      )}
      {token && (
        <SecretPanel
          title={`Enroll ${token.name}`}
          description={`Run the first command on the new server, then start it with state_dir: ${token.name}-state in edge.yaml. The token works once and expires ${absolute(token.expires_at)}.`}
          lines={enrollCommands('edge', token, settings.server)}
          onDone={() => setToken(null)}
        />
      )}
      <Loadable query={edges} cols={5}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No enrolled edges">The control plane’s own edge does not appear here. Enroll more to add regions or capacity.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Edge</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Config</TableHead>
                  <TableHead>Last contact</TableHead>
                  <TableHead>Enrolled</TableHead>
                  {admin && (
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((e) => (
                  <TableRow key={e.name}>
                    <TableCell className="font-medium">{e.name}</TableCell>
                    <TableCell className={e.status === 'active' ? '' : 'text-destructive'}>{e.status === 'active' ? 'Active' : 'Revoked'}</TableCell>
                    <TableCell>
                      <ConfigState a={e} />
                    </TableCell>
                    <TableCell>
                      <Ago t={e.last_seen} />
                    </TableCell>
                    <TableCell>
                      <Ago t={e.created_at} />
                    </TableCell>
                    {admin && (
                      <TableCell className="text-right">
                        {e.status === 'active' && (
                          <Confirm
                            title={`Revoke ${e.name}?`}
                            description="Its certificate stops working at once and connectors stop using it. Take it out of DNS first."
                            confirm="Revoke edge"
                            typed={e.name}
                            onConfirm={() => revoke.mutateAsync(e.name)}
                          >
                            <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Revoke ${e.name}`}>
                              Revoke
                            </Button>
                          </Confirm>
                        )}
                      </TableCell>
                    )}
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
