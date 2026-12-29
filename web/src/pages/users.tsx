import type { Resource, User } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Ago, Confirm, EmptyState, Loadable, PageHeader, Sub } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { labels } from '@/lib/services'
import { useSession } from '@/lib/session'

export function UsersPage({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const users = useGet<User[]>(`${scope.base}/users`)
  const label = labels(useGet<Resource[]>(`${scope.base}/resources`).data)
  const signOut = useChange((id: string) => api('DELETE', `${scope.base}/users/${enc(id)}/sessions`), [`${scope.base}/users`])
  const edit = can(me, 'operator')
  return (
    <>
      <PageHeader title="Users" description="People who have signed in to this organization’s resources." />
      <Loadable query={users} cols={5}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No one has signed in yet">Users appear here after their first sign-in to a resource with single sign-on.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>User</TableHead>
                  <TableHead>Groups</TableHead>
                  <TableHead>First sign-in</TableHead>
                  <TableHead>Last sign-in</TableHead>
                  {edit && (
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((u) => {
                  const who = u.pin_for ? 'PIN visitors' : u.email || u.subject
                  return (
                    <TableRow key={u.id}>
                      <TableCell>
                        <span className="font-medium">{who}</span>
                        {u.pin_for ? <Sub>Everyone who used the PIN of {label[u.pin_for] ?? u.pin_for}</Sub> : u.guest ? <Sub>Guest, with a code by email</Sub> : u.name && <Sub>{u.name}</Sub>}
                      </TableCell>
                      <TableCell className="whitespace-normal">{u.groups?.length ? u.groups.join(', ') : <span className="text-muted-foreground">None</span>}</TableCell>
                      <TableCell>
                        <Ago t={u.created_at} />
                      </TableCell>
                      <TableCell>
                        <Ago t={u.last_login} />
                      </TableCell>
                      {edit && (
                        <TableCell className="text-right">
                          <Confirm
                            title={`Sign ${who} out everywhere?`}
                            description={
                              u.pin_for
                                ? 'Everything they have open closes within a second, in every tab. They can enter the PIN again, unless you change it.'
                                : u.guest
                                  ? 'Everything they have open closes within a second, in every tab. To get back in, they need a new code by email.'
                                  : 'Everything they have open closes within a second, in every tab and on every device, and so does this console if they are an admin here. To get back in, they have to sign in again at your identity provider.'
                            }
                            confirm="Sign out everywhere"
                            onConfirm={() => signOut.mutateAsync(u.id)}
                          >
                            <Button variant="outline" size="sm" aria-label={`Sign ${who} out everywhere`}>
                              Sign out everywhere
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
    </>
  )
}
