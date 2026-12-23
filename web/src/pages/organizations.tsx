import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { Plus } from 'lucide-react'
import type { Organization } from '@/api/types.gen'
import { Ago, EmptyState, FormPanel, Loadable, Mono, NAME_HELP, NAME_PATTERN, PageHeader, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { shortName } from '@/lib/names'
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
                      {!!o.open_alerts && (
                        <Link
                          to={`/orgs/${enc(o.slug)}/alerts`}
                          className="ml-2 inline-flex rounded-full bg-destructive px-2 py-0.5 text-xs font-medium text-white focus-visible:ring-[3px] focus-visible:ring-destructive/40 focus-visible:outline-none"
                        >
                          {o.open_alerts} open alert{o.open_alerts === 1 ? '' : 's'}
                        </Link>
                      )}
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
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  // The short name follows the display name until someone types their own.
  // Emptying it, or typing what it would have been, hands it back.
  const [ownSlug, setOwnSlug] = useState(false)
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
        create.mutate({ slug, name: name.trim() || slug } as Organization, { onSuccess: () => navigate(`/orgs/${enc(slug)}/sites`) })
      }
    >
      <TextField
        id="org-name"
        label="Display name"
        placeholder="Acme Corporation"
        value={name}
        onChange={(e) => {
          setName(e.target.value)
          if (!ownSlug) setSlug(shortName(e.target.value))
        }}
        autoFocus
      />
      <TextField
        id="org-slug"
        label="Short name"
        required
        pattern={NAME_PATTERN}
        maxLength={63}
        placeholder="acme"
        help={'Used in URLs and the API; it cannot be changed later. ' + NAME_HELP}
        value={slug}
        onChange={(e) => {
          const v = e.target.value.toLowerCase()
          setSlug(v)
          setOwnSlug(v !== '' && v !== shortName(name))
        }}
      />
    </FormPanel>
  )
}
