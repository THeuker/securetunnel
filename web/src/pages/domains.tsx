import { useState } from 'react'
import { Plus } from 'lucide-react'
import type { Domain } from '@/api/types.gen'
import type { Scope } from '@/App'
import { ActionError, Confirm, CopyButton, EmptyState, FormPanel, Loadable, Mono, PageHeader, Sub, TextField, When } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'

export function DomainsPage({ scope }: { scope: Scope }) {
  const { me, settings } = useSession()
  const path = `${scope.base}/domains`
  const domains = useGet<Domain[]>(path)
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const add = useChange((n: string) => api('POST', path, { name: n }), [path])
  const verify = useChange((n: string) => api('POST', `${path}/${enc(n)}/verify`), [path])
  const remove = useChange((n: string) => api('DELETE', `${path}/${enc(n)}`), [path])
  const edit = can(me, 'operator')
  const dd = settings.default_domain
  const org = scope.kind === 'org' ? scope.org : ''
  return (
    <>
      <PageHeader title="Domains" description={(dd ? `Names under ${org}.${dd} work without this. ` : '') + 'Other hostnames need a domain you have proven with a DNS record.'}>
        {edit && !adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            Add domain
          </Button>
        )}
      </PageHeader>
      {adding && (
        <FormPanel
          title="Add a domain"
          submit="Add domain"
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
          <TextField id="domain-name" label="Domain" required placeholder="example.com" help="Covers the domain and every name under it." value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        </FormPanel>
      )}
      <ActionError error={verify.error} />
      <Loadable query={domains} cols={4}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No domains yet">Add one to publish resources under your own hostnames.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Domain</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>DNS record</TableHead>
                  {edit && (
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((d) => (
                  <TableRow key={d.name}>
                    <TableCell className="align-top font-medium">{d.name}</TableCell>
                    <TableCell className="align-top">
                      {d.verified ? (
                        <>
                          <span className="text-success">Verified</span>
                          <Sub>
                            <When t={d.verified_at} />
                          </Sub>
                        </>
                      ) : (
                        <span className="text-warning">Waiting for the DNS record</span>
                      )}
                    </TableCell>
                    <TableCell className="align-top whitespace-normal">
                      {d.verified ? (
                        <span className="text-muted-foreground">Can be removed from DNS now</span>
                      ) : (
                        <div className="space-y-1">
                          <Sub>TXT record at</Sub>
                          <Mono>{d.txt_name}</Mono>
                          <Sub>with the value</Sub>
                          <div className="flex items-center gap-2">
                            <Mono>{d.txt_value}</Mono>
                            <CopyButton text={d.txt_value ?? ''} />
                          </div>
                        </div>
                      )}
                    </TableCell>
                    {edit && (
                      <TableCell className="text-right align-top">
                        <div className="flex justify-end gap-1">
                          {!d.verified && (
                            <Button variant="outline" size="sm" disabled={verify.isPending && verify.variables === d.name} onClick={() => verify.mutate(d.name)} aria-label={`Check the DNS record for ${d.name}`}>
                              Check now
                            </Button>
                          )}
                          <Confirm
                            title={`Remove ${d.name}?`}
                            description="Resources can no longer use hostnames under it. A domain that resources still use cannot be removed."
                            confirm="Remove domain"
                            onConfirm={() => remove.mutateAsync(d.name)}
                          >
                            <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Remove ${d.name}`}>
                              Remove
                            </Button>
                          </Confirm>
                        </div>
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
