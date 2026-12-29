import { useState } from 'react'
import { Plus } from 'lucide-react'
import type { Edge, EnrollmentToken } from '@/api/types.gen'
import { Ago, ConfigState, Confirm, EmptyState, FormPanel, Loadable, NAME_HELP, NAME_PATTERN, PageHeader, Sub, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'
import { EdgeEnrollPanel, EdgesInDNS } from '@/components/edge-setup'
import { hostOf, waitingText } from '@/lib/edges'

export function EdgesPage() {
  const { me } = useSession()
  const edges = useGet<Edge[]>('/edges', { refetchInterval: 5000 })
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [address, setAddress] = useState('')
  const [moving, setMoving] = useState<{ name: string; address: string } | null>(null)
  const [token, setToken] = useState<EnrollmentToken | null>(null)
  const create = useChange((v: { name: string; address: string }) => api<EnrollmentToken>('POST', '/edges/enrollment-tokens', v), ['/edges'])
  const move = useChange((v: { name: string; address: string }) => api('PATCH', `/edges/${enc(v.name)}`, { address: v.address }), ['/edges'])
  const revoke = useChange((n: string) => api('DELETE', `/edges/${enc(n)}`), ['/edges'])
  const admin = can(me, 'admin')
  return (
    <>
      <PageHeader title="Edges" description="The public servers that terminate TLS, sign people in and carry traffic to connectors. With a second edge on another server, services stay reachable when one is down.">
        {admin && !adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            New edge
          </Button>
        )}
      </PageHeader>
      {adding && (
        <FormPanel
          title="Add an edge"
          submit="Add edge"
          pending={create.isPending}
          error={create.error}
          onCancel={() => setAdding(false)}
          onSubmit={() =>
            create.mutate({ name, address }, {
              onSuccess: (t) => {
                setToken(t)
                setAdding(false)
                setName('')
                setAddress('')
              },
            })
          }
        >
          <TextField id="edge-name" label="Edge name" required pattern={NAME_PATTERN} help={NAME_HELP} placeholder="ams-1" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
          <TextField id="edge-address" label="Public IP address of its server" required help="Where connectors reach this server, and visitors later." placeholder="203.0.113.7" value={address} onChange={(e) => setAddress(e.target.value)} />
        </FormPanel>
      )}
      {token && (
        <EdgeEnrollPanel key={token.token} token={token} edge={edges.data?.find((e) => e.name === token.name && e.status === 'active')} onDone={() => setToken(null)} />
      )}
      {moving && (
        <FormPanel
          title={`Address of ${moving.name}`}
          submit="Save"
          pending={move.isPending}
          error={move.error}
          onCancel={() => setMoving(null)}
          onSubmit={() => move.mutate(moving, { onSuccess: () => setMoving(null) })}
        >
          <TextField id="edge-move" label="Public IP address" required help="Connectors open their tunnel to this address." placeholder="203.0.113.7" value={moving.address} onChange={(e) => setMoving({ ...moving, address: e.target.value })} autoFocus />
        </FormPanel>
      )}
      <Loadable query={edges} cols={6}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No edges">Enroll an edge, or run one in the control plane with edge: in server.yaml.</EmptyState>
          ) : (
            <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Edge</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Connectors</TableHead>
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
                      {e.address && e.status === 'active' && <Sub>{hostOf(e.address)}</Sub>}
                    </TableCell>
                    <TableCell>
                      <EdgeState e={e} />
                    </TableCell>
                    <TableCell>
                      <ConnectorsState e={e} />
                    </TableCell>
                    <TableCell>
                      <ConfigState a={e} />
                    </TableCell>
                    <TableCell>
                      <Ago t={e.last_seen} />
                    </TableCell>
                    <TableCell>{e.builtin ? <span className="text-muted-foreground">Built in</span> : <Ago t={e.created_at} />}</TableCell>
                    {admin && (
                      <TableCell className="text-right whitespace-nowrap">
                        {e.status === 'active' && (list.length > 1 || !e.builtin) && (
                          <Button
                            variant="ghost"
                            size="sm"
                            aria-label={`Change the address of ${e.name}`}
                            onClick={() => {
                              move.reset()
                              setMoving({ name: e.name, address: hostOf(e.address) })
                            }}
                          >
                            Address
                          </Button>
                        )}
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
            <EdgesInDNS edges={list} />
            </>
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
  if (e.status !== 'active') return <span className="text-destructive">Revoked</span>
  if (!e.address) return <>Active</>
  return e.ready ? <>Ready</> : <span className="text-muted-foreground">Getting ready</span>
}

// ConnectorsState says how many connectors have a tunnel to an edge, and
// which do not.
function ConnectorsState({ e }: { e: Edge }) {
  if (e.status !== 'active' || !e.address) return <span className="text-muted-foreground">Not reported</span>
  const missing = e.waiting_count ?? 0
  return (
    <>
      {missing ? `${e.connectors} of ${e.connectors + missing}` : e.connectors}
      {missing > 0 && <Sub className="max-w-80">{waitingText(e)}</Sub>}
    </>
  )
}
