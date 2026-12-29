import { useState } from 'react'
import { Link } from 'react-router'
import { ArrowRight, Pencil, Plus, Trash2 } from 'lucide-react'
import { useQueries } from '@tanstack/react-query'
import type { Connector, Domain, Resource, Site } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Confirm, EmptyState, Loadable, Mono, PageHeader, Sub } from '@/components/common'
import { ServiceCheck } from '@/components/service-check'
import { ServiceForm } from '@/components/service-form'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { describeAccess } from '@/lib/access'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { lapsedFor } from '@/lib/domains'
import { labelOf } from '@/lib/services'
import { useSession } from '@/lib/session'

export function ResourcesPage({ scope }: { scope: Scope }) {
  const { me, settings } = useSession()
  const domains = useGet<Domain[]>(`${scope.base}/domains`)
  const included = scope.kind === 'org' && settings.default_domain ? `${scope.org}.${settings.default_domain}` : ''
  const resources = useGet<Resource[]>(`${scope.base}/resources`)
  const sites = useGet<Site[]>(`${scope.base}/sites`)
  const connectors = useQueries({
    queries: (sites.data ?? []).map((s) => ({
      queryKey: ['GET', `${scope.base}/sites/${enc(s.name)}/connectors`],
      queryFn: () => api<Connector[]>('GET', `${scope.base}/sites/${enc(s.name)}/connectors`),
    })),
  })
  const live: Record<string, number | undefined> = {}
  ;(sites.data ?? []).forEach((s, i) => {
    const c = connectors[i]?.data
    live[s.name] = c ? (c ?? []).filter((x) => x.status === 'active').length : undefined
  })
  const [form, setForm] = useState<Resource | null>(null)
  const [saved, setSaved] = useState<Resource | null>(null)
  const del = useChange((name: string) => api('DELETE', `${scope.base}/resources/${enc(name)}`), [`${scope.base}/resources`])
  const edit = can(me, 'operator')

  return (
    <>
      <PageHeader title="Resources" description="What the edges publish, and where each request goes.">
        {edit && (
          <Button asChild>
            <Link to={`${scope.base}/publish`}>
              <Plus />
              Publish a service
            </Link>
          </Button>
        )}
      </PageHeader>
      {form && (
        <section aria-labelledby="edit-service" className="mb-8 max-w-2xl rounded-lg bg-muted p-5">
          <h3 id="edit-service" className="mb-5 font-semibold">
            Edit {labelOf(form)}
          </h3>
          <ServiceForm
            key={form.name}
            scope={scope}
            sites={sites.data ?? []}
            existing={form}
            onCancel={() => setForm(null)}
            onSaved={(r) => {
              setSaved(r)
              setForm(null)
            }}
          />
        </section>
      )}
      {saved && !form && (
        <div className="mb-8 max-w-2xl">
          <ServiceCheck key={JSON.stringify(saved)} scope={scope} resource={saved} onEdit={() => setForm(saved)} onChanged={setSaved} />
        </div>
      )}
      {
        <Loadable query={resources} cols={6}>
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
                Make an app, a server or a database in your network reachable, for the people you choose.
              </EmptyState>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Resource</TableHead>
                    <TableHead>Address</TableHead>
                    <TableHead className="w-6 px-0">
                      <span className="sr-only">to</span>
                    </TableHead>
                    <TableHead>Site</TableHead>
                    <TableHead>Target</TableHead>
                    <TableHead>Access</TableHead>
                    {edit && (
                      <TableHead>
                        <span className="sr-only">Actions</span>
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rs.map((r) => {
                    const n = live[r.site]
                    const lapsed = lapsedFor(r.hostname, included, domains.data ?? [])
                    const { who, from } = describeAccess(r)
                    return (
                      <TableRow key={r.name} className={r.name === saved?.name ? 'bg-accent/60' : undefined}>
                        <TableCell className="font-medium">{labelOf(r)}</TableCell>
                        <TableCell>
                          {r.hostname ? <Mono>{r.hostname}</Mono> : <Mono>:{r.listen_port}</Mono>}
                          <Sub>{r.type === 'udp' ? 'UDP port on every edge' : r.type !== 'tcp' ? (r.scheme === 'https' ? 'HTTPS to the target' : 'HTTP to the target') : r.hostname ? 'TCP, with st access tcp' : 'TCP port on every edge'}</Sub>
                          {lapsed && (
                            <Sub className="text-destructive">
                              Off: {lapsed.name} is{' '}
                              <Link to={`${scope.base}/domains`} className="underline underline-offset-4">
                                no longer verified
                              </Link>
                            </Sub>
                          )}
                        </TableCell>
                        <TableCell className="w-6 px-0 text-muted-foreground">
                          <ArrowRight className="size-4" aria-hidden />
                        </TableCell>
                        <TableCell>
                          {r.site}
                          {n === undefined ? (
                            <Sub>&nbsp;</Sub>
                          ) : n ? (
                            <Sub>
                              {n} connector{n > 1 ? 's' : ''}
                            </Sub>
                          ) : (
                            <Sub className="text-destructive">No connector</Sub>
                          )}
                        </TableCell>
                        <TableCell>
                          <Mono>{r.target}</Mono>
                        </TableCell>
                        <TableCell>
                          {who}
                          <Sub>{from}</Sub>
                        </TableCell>
                        {edit && (
                          <TableCell className="text-right whitespace-nowrap">
                            <Button
                              variant="ghost"
                              size="sm"
                              aria-label={`Edit ${labelOf(r)}`}
                              onClick={() => {
                                setSaved(null)
                                setForm(r)
                                window.scrollTo({ top: 0 })
                              }}
                            >
                              <Pencil />
                              Edit
                            </Button>
                            <Confirm
                              title={`Delete ${labelOf(r)}?`}
                              description="The edges stop serving it within a second. You can add it again later."
                              confirm="Delete resource"
                              onConfirm={() => del.mutateAsync(r.name)}
                            >
                              <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Delete ${labelOf(r)}`}>
                                <Trash2 />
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
      }
    </>
  )
}
