import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { Plus } from 'lucide-react'
import type { Organization } from '@/api/types.gen'
import { Ago, EmptyState, FormPanel, Loadable, Mono, NAME_HELP, NAME_PATTERN, PageHeader, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'

export function OrganizationsPage() {
  const { me } = useSession()
  const orgs = useGet<Organization[]>('/orgs')
  const [adding, setAdding] = useState(false)
  return (
    <>
      <PageHeader title="Organizations" description="Each organization has its own sites, resources, sign-in and admins.">
        {can(me, 'admin') && !adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            New organization
          </Button>
        )}
      </PageHeader>
      {adding && <NewOrganization onClose={() => setAdding(false)} />}
      <Loadable query={orgs} cols={3}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No organizations yet">Create one for each customer. Each gets its own sites, resources and sign-in.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Organization</TableHead>
                  <TableHead>Short name</TableHead>
                  <TableHead>Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((o) => (
                  <TableRow key={o.slug}>
                    <TableCell>
                      <Link to={`/orgs/${enc(o.slug)}/resources`} className="font-medium underline-offset-4 hover:underline">
                        {o.name || o.slug}
                      </Link>
                    </TableCell>
                    <TableCell>
                      <Mono>{o.slug}</Mono>
                    </TableCell>
                    <TableCell>
                      <Ago t={o.created_at} />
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

function NewOrganization({ onClose }: { onClose: () => void }) {
  const [slug, setSlug] = useState('')
  const [name, setName] = useState('')
  const navigate = useNavigate()
  const create = useChange((o: Organization) => api('POST', '/orgs', o), ['/orgs'])
  return (
    <FormPanel
      title="New organization"
      submit="Create organization"
      pending={create.isPending}
      error={create.error}
      onCancel={onClose}
      onSubmit={() =>
        create.mutate({ slug, name: name || slug } as Organization, { onSuccess: () => navigate(`/orgs/${enc(slug)}/sites`) })
      }
    >
      <TextField id="org-slug" label="Short name" required pattern={NAME_PATTERN} placeholder="acme" help={'Used in URLs and the API. ' + NAME_HELP} value={slug} onChange={(e) => setSlug(e.target.value)} autoFocus />
      <TextField id="org-name" label="Display name" placeholder="Acme Corporation" value={name} onChange={(e) => setName(e.target.value)} />
    </FormPanel>
  )
}
