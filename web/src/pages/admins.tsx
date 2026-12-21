import { useState } from 'react'
import { Plus } from 'lucide-react'
import type { Admin } from '@/api/types.gen'
import type { Scope } from '@/App'
import { ActionError, Ago, Confirm, EmptyState, FormPanel, Loadable, PageHeader, SelectField, Sub, TextField } from '@/components/common'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ROLES, api, enc, roleLabel, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'

// AdminsPage lists an organization's admins, or the provider's staff.
export function AdminsPage({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const staff = scope.kind === 'provider'
  const path = staff ? '/admins' : `${scope.base}/admins`
  const admins = useGet<Admin[]>(path)
  const [adding, setAdding] = useState(false)
  const setRole = useChange((v: { id: string; role: string }) => api('PATCH', `${path}/${enc(v.id)}`, { role: v.role }), [path])
  const remove = useChange((id: string) => api('DELETE', `${path}/${enc(id)}`), [path])
  return (
    <>
      <PageHeader
        title={staff ? 'Staff' : 'Admins'}
        description={staff ? 'Staff sign in with the provider’s identity provider and can act in every organization.' : 'They sign in to this console with the organization’s identity provider.'}
      >
        {!adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            {staff ? 'Add staff' : 'Add admin'}
          </Button>
        )}
      </PageHeader>
      {adding && <AddAdmin path={path} staff={staff} onClose={() => setAdding(false)} />}
      <ActionError error={setRole.error} />
      <Loadable query={admins} cols={4}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="Nobody yet">{staff ? 'Add staff by email; they sign in with your identity provider.' : 'Add the customer’s admins by email.'}</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{staff ? 'Staff' : 'Admin'}</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Sign-in</TableHead>
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((a) => {
                  const self = me.kind === 'admin' && a.email === me.email && (a.org ?? '') === (me.org ?? '')
                  return (
                    <TableRow key={a.id}>
                      <TableCell>
                        <span className="font-medium">{a.email}</span> {self && <Badge variant="secondary">You</Badge>}
                        {a.name && <Sub>{a.name}</Sub>}
                      </TableCell>
                      <TableCell>
                        <Select value={a.role} disabled={self || setRole.isPending} onValueChange={(role) => setRole.mutate({ id: a.id, role })}>
                          <SelectTrigger size="sm" className="w-32" aria-label={`Role for ${a.email}`} title={self ? 'You cannot change your own role.' : undefined}>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {ROLES.map((r) => (
                              <SelectItem key={r} value={r}>
                                {roleLabel(r)}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </TableCell>
                      <TableCell>
                        {a.signed_in_before ? (
                          <>
                            Last <Ago t={a.last_login} />
                          </>
                        ) : (
                          <span className="text-muted-foreground">Has not signed in yet</span>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        {!self && (
                          <Confirm
                            title={`Remove ${a.email}?`}
                            description="Their console sessions and personal tokens stop working at once."
                            confirm="Remove"
                            onConfirm={() => remove.mutateAsync(a.id)}
                          >
                            <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Remove ${a.email}`}>
                              Remove
                            </Button>
                          </Confirm>
                        )}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )
        }
      </Loadable>
    </>
  )
}

function AddAdmin({ path, staff, onClose }: { path: string; staff: boolean; onClose: () => void }) {
  const [email, setEmail] = useState('')
  const [role, setRole] = useState('viewer')
  const add = useChange((a: Partial<Admin>) => api('POST', path, a), [path])
  return (
    <FormPanel title={staff ? 'Add staff' : 'Add an admin'} submit={staff ? 'Add staff' : 'Add admin'} pending={add.isPending} error={add.error} onCancel={onClose} onSubmit={() => add.mutate({ email, role }, { onSuccess: onClose })}>
      <TextField id="admin-email" label="Email" type="email" required placeholder="ana@example.com" help="Their first sign-in with this email binds the account to them." value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />
      <SelectField id="admin-role" label="Role" value={role} onChange={setRole} options={ROLES.map((r) => [r, roleLabel(r)])} />
    </FormPanel>
  )
}
