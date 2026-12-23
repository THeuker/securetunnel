import { useState } from 'react'
import { useNavigate } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { Loader2, Pencil, Trash2 } from 'lucide-react'
import type { Organization, OrgContents } from '@/api/types.gen'
import { ActionError, Confirm, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { api, can, enc, isStaff, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'

// OrgActions renames an organization and, for provider admins, deletes it.
export function OrgActions({ org, name }: { org: string; name: string }) {
  const { me } = useSession()
  const canDelete = isStaff(me) && can(me, 'admin')
  if (!can(me, 'operator')) return null
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Rename org={org} name={name} />
      {canDelete && <Delete org={org} name={name} />}
    </div>
  )
}

function Rename({ org, name }: { org: string; name: string }) {
  const [open, setOpen] = useState(false)
  const [value, setValue] = useState(name)
  const save = useChange((n: string) => api<Organization>('PATCH', `/orgs/${enc(org)}`, { name: n }), ['/orgs'])
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o)
        if (o) {
          setValue(name)
          save.reset()
        }
      }}
    >
      <DialogTrigger asChild>
        <Button variant="outline" size="sm">
          <Pencil />
          Rename
        </Button>
      </DialogTrigger>
      <DialogContent>
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault()
            e.stopPropagation()
            save.mutate(value.trim(), { onSuccess: () => setOpen(false) })
          }}
        >
          <DialogHeader>
            <DialogTitle>Rename the organization</DialogTitle>
            <DialogDescription>The display name is what people see. The short name, {org}, stays: it is part of hostnames and connector certificates.</DialogDescription>
          </DialogHeader>
          <TextField id="org-rename" label="Display name" required maxLength={200} value={value} onChange={(e) => setValue(e.target.value)} autoFocus />
          <ActionError error={save.error} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={save.isPending || !value.trim()}>
              {save.isPending && <Loader2 className="animate-spin" />}
              Save
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function Delete({ org, name }: { org: string; name: string }) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  return (
    <Confirm
      title={`Delete ${name}?`}
      description={<Contents org={org} />}
      confirm="Delete organization"
      typed={org}
      onConfirm={async () => {
        await api('DELETE', `/orgs/${enc(org)}`)
        navigate('/')
        // Forget the organization's pages, so nothing asks for them again.
        qc.removeQueries({ predicate: (q) => typeof q.queryKey[1] === 'string' && q.queryKey[1].startsWith(`/orgs/${enc(org)}/`) })
        await qc.invalidateQueries({ queryKey: ['GET', '/orgs'], exact: true })
      }}
    >
      <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive">
        <Trash2 />
        Delete
      </Button>
    </Confirm>
  )
}

function Contents({ org }: { org: string }) {
  const c = useGet<OrgContents>(`/orgs/${enc(org)}/contents`)
  const n = (k: number, one: string) => `${k} ${one}${k === 1 ? '' : 's'}`
  return (
    <span className="grid gap-2">
      <span>
        {c.data
          ? `This deletes ${n(c.data.sites, 'site')}, ${n(c.data.connectors, 'connector')}, ${n(c.data.resources, 'resource')}, ${n(c.data.users, 'user')} and ${n(c.data.admins, 'admin')}, with its domains, policies, tokens and sign-in settings.`
          : 'This deletes its sites, connectors, resources, users and admins, with its domains, policies, tokens and sign-in settings.'}
      </span>
      <span>Its connectors stop working at once and everyone is signed out. The audit log keeps its history. This cannot be undone: make a backup first if you may need it.</span>
    </span>
  )
}
