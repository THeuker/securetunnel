import { useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { useQueryClient } from '@tanstack/react-query'
import type { Connector, EnrollmentToken, Resource, Site } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Ago, ConfigState, Confirm, EmptyState, FormPanel, Loadable, NAME_HELP, NAME_PATTERN, PageHeader, Sub, TextField, When } from '@/components/common'
import { EnrollPanel } from '@/components/enroll-panel'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { absolute } from '@/lib/format'
import { freeName } from '@/lib/target'
import { useSession } from '@/lib/session'

export function SitesPage({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const sites = useGet<Site[]>(`${scope.base}/sites`)
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const add = useChange((n: string) => api('POST', `${scope.base}/sites`, { name: n }), [`${scope.base}/sites`])
  return (
    <>
      <PageHeader title="Sites and connectors" description="A site is a network that connectors reach into. Each connector dials out to the edges.">
        {can(me, 'operator') && !adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            Add site
          </Button>
        )}
      </PageHeader>
      {adding && (
        <FormPanel
          title="Add a site"
          submit="Add site"
          pending={add.isPending}
          error={add.error}
          onCancel={() => setAdding(false)}
          onSubmit={() =>
            add.mutate(name, {
              onSuccess: () => {
                setAdding(false)
                setName('')
              },
            })
          }
        >
          <TextField id="site-name" label="Name" required pattern={NAME_PATTERN} help={NAME_HELP} placeholder="office" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        </FormPanel>
      )}
      <Loadable query={sites} cols={4}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No sites yet">Add a site for each network you want to reach, such as an office or a data center.</EmptyState>
          ) : (
            <div className="space-y-10">
              {list.map((s) => (
                <SiteBlock key={s.name} scope={scope} site={s} />
              ))}
            </div>
          )
        }
      </Loadable>
    </>
  )
}

function SiteBlock({ scope, site }: { scope: Scope; site: Site }) {
  const { me } = useSession()
  const path = `${scope.base}/sites/${enc(site.name)}`
  const conns = useGet<Connector[]>(`${path}/connectors`)
  const [enrolling, setEnrolling] = useState(false)
  const [name, setName] = useState('')
  const [token, setToken] = useState<EnrollmentToken | null>(null)
  const create = useChange((n: string) => api<EnrollmentToken>('POST', `${path}/enrollment-tokens`, { name: n }), [])
  const revoke = useChange((n: string) => api('DELETE', `${path}/connectors/${enc(n)}`), [`${path}/connectors`])
  const resources = useGet<Resource[]>(`${scope.base}/resources`)
  const qc = useQueryClient()
  const edit = can(me, 'operator')
  // A site can go once nothing uses it: no active connector, no resource.
  const empty = conns.isSuccess && resources.isSuccess && !conns.data?.some((c) => c.status === 'active') && !resources.data?.some((r) => r.site === site.name)
  const remove = async () => {
    await api('DELETE', path)
    // Drop it from the list first, so nothing asks for its connectors again.
    const key = ['GET', `${scope.base}/sites`]
    qc.setQueryData<Site[]>(key, (old) => old?.filter((s) => s.name !== site.name))
    await qc.invalidateQueries({ queryKey: key, exact: true })
  }
  return (
    <section aria-labelledby={`site-${site.name}`}>
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h3 id={`site-${site.name}`} className="font-semibold">
            {site.name}
          </h3>
          <p className="text-xs text-muted-foreground">Added {absolute(site.created_at)}</p>
        </div>
        {edit && !enrolling && (
          <div className="flex flex-wrap gap-2">
            {empty && (
              <Confirm
                title={`Delete ${site.name}?`}
                description="Nothing uses this site. Its revoked connectors are removed with it, and their certificates stay revoked."
                confirm="Delete site"
                onConfirm={remove}
              >
                <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Delete site ${site.name}`}>
                  <Trash2 />
                  Delete site
                </Button>
              </Confirm>
            )}
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setName(freeName('connector', (conns.data ?? []).map((c) => c.name)))
                setEnrolling(true)
              }}
            >
              <Plus />
              New connector
            </Button>
          </div>
        )}
      </div>
      {enrolling && (
        <FormPanel
          title={`New connector in ${site.name}`}
          submit="Get the command"
          pending={create.isPending}
          error={create.error}
          onCancel={() => setEnrolling(false)}
          onSubmit={() =>
            create.mutate(name, {
              onSuccess: (t) => {
                setToken(t)
                setEnrolling(false)
                setName('')
              },
            })
          }
        >
          <TextField id={`conn-${site.name}`} label="Connector name" required pattern={NAME_PATTERN} help={NAME_HELP + ' One name per machine.'} placeholder="nuc-1" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        </FormPanel>
      )}
      {token && (
        <EnrollPanel scope={scope} site={site.name} token={token} onDone={() => setToken(null)} />
      )}
      <Loadable query={conns} cols={5}>
        {(cs) =>
          !cs?.length ? (
            <EmptyState title="No connectors yet">Enroll one on a machine in this site that can reach your services.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Connector</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Config</TableHead>
                  <TableHead>Last contact</TableHead>
                  <TableHead>Certificate until</TableHead>
                  {edit && (
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {cs.map((c) => (
                  <TableRow key={c.name}>
                    <TableCell className="font-medium">{c.name}</TableCell>
                    <TableCell className={c.status === 'active' ? '' : 'text-destructive'}>
                      {c.status === 'active' ? 'Active' : 'Revoked'}
                      {c.status === 'active' && c.tunnels !== undefined && (
                        <Sub className={c.tunnels ? undefined : 'text-destructive'}>{c.tunnels ? `${c.tunnels} tunnel${c.tunnels === 1 ? '' : 's'} to the edge` : 'No tunnel to the edge'}</Sub>
                      )}
                    </TableCell>
                    <TableCell>
                      <ConfigState a={c} />
                    </TableCell>
                    <TableCell>
                      <Ago t={c.last_seen} />
                    </TableCell>
                    <TableCell>
                      <When t={c.cert_not_after} />
                    </TableCell>
                    {edit && (
                      <TableCell className="text-right">
                        {c.status === 'active' && (
                          <Confirm
                            title={`Revoke ${c.name}?`}
                            description="Its certificate stops working at once and its tunnels close. To use the machine again, enroll it under a new name."
                            confirm="Revoke connector"
                            typed={c.name}
                            onConfirm={() => revoke.mutateAsync(c.name)}
                          >
                            <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Revoke ${c.name}`}>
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
    </section>
  )
}
