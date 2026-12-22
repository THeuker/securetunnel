import { useState } from 'react'
import { Plus } from 'lucide-react'
import type { Edge, EnrollmentToken } from '@/api/types.gen'
import { Ago, ConfigState, Confirm, EmptyState, FormPanel, Loadable, NAME_HELP, NAME_PATTERN, PageHeader, SecretPanel, Sub, TextField } from '@/components/common'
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
      <PageHeader title="Edges" description="The public servers that terminate TLS, sign people in and carry traffic to connectors. Enroll more edges to add regions or capacity.">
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
          description={`Install st from the GitHub release on the new server, run the first command there, then start it with state_dir: ${token.name}-state in edge.yaml. The token works once and expires ${absolute(token.expires_at)}.`}
          lines={enrollCommands('edge', token, settings.server)}
          onDone={() => setToken(null)}
        />
      )}
      <Loadable query={edges} cols={5}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No edges">Enroll an edge, or run one in the control plane with edge: in server.yaml.</EmptyState>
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
                    <TableCell className="font-medium">
                      {e.name}
                      {e.builtin && <Sub>In the control plane</Sub>}
                    </TableCell>
                    <TableCell>
                      <EdgeState e={e} />
                    </TableCell>
                    <TableCell>
                      <ConfigState a={e} />
                    </TableCell>
                    <TableCell>
                      <Ago t={e.last_seen} />
                    </TableCell>
                    <TableCell>{e.builtin ? <span className="text-muted-foreground">Built in</span> : <Ago t={e.created_at} />}</TableCell>
                    {admin && (
                      <TableCell className="text-right">
                        {e.status === 'active' && !e.builtin && (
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

// EdgeState is an enrolled edge's status, or the built-in edge's health.
function EdgeState({ e }: { e: Edge }) {
  if (e.builtin) {
    if (e.health === 'healthy') return <>Healthy</>
    return (
      <>
        <span className="text-destructive">Unhealthy</span>
        {e.health_error && (
          <Sub className="max-w-80 truncate" title={e.health_error}>
            {e.health_error}
          </Sub>
        )}
      </>
    )
  }
  return e.status === 'active' ? <>Active</> : <span className="text-destructive">Revoked</span>
}
