import { useSearchParams } from 'react-router'
import type { AuditEvent, Resource } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Ago, EmptyState, Field, Loadable, Mono, PageHeader } from '@/components/common'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useGet } from '@/lib/api'
import { labels } from '@/lib/services'

const LIMITS = ['100', '500', '2000']

// AuditPage shows an organization's audit log, or the whole instance's.
// The filter and the number of events live in the URL.
export function AuditPage({ scope }: { scope: Scope }) {
  const [params, setParams] = useSearchParams()
  const limit = LIMITS.includes(params.get('limit') ?? '') ? params.get('limit')! : '100'
  const filter = params.get('q') ?? ''
  const path = (scope.kind === 'org' ? `${scope.base}/audit` : '/audit') + `?limit=${limit}`
  const events = useGet<AuditEvent[]>(path)
  const provider = scope.kind === 'provider'
  const resources = useGet<Resource[]>(provider ? null : `${scope.base}/resources`)
  const label = labels(resources.data)
  // Only these events have a service as their target.
  const target = (e: AuditEvent) => (/^(resource|user\.login)\b/.test(e.action) && label[e.target ?? '']) || e.target
  const update = (k: string, v: string, def: string) => {
    const next = new URLSearchParams(params)
    if (v && v !== def) next.set(k, v)
    else next.delete(k)
    setParams(next, { replace: true })
  }
  return (
    <>
      <PageHeader title="Audit log" description={provider ? 'Every change on this instance, newest first.' : 'Every change in this organization, including what provider staff did.'} />
      <form role="search" className="mb-6 grid max-w-2xl grid-cols-[minmax(0,1fr)_12rem] gap-4" onSubmit={(e) => e.preventDefault()}>
        <Field id="audit-q" label="Filter">
          <Input id="audit-q" type="search" placeholder="admin.login, alice@example.com" autoComplete="off" spellCheck={false} value={filter} onChange={(e) => update('q', e.target.value, '')} />
        </Field>
        <Field id="audit-limit" label="Events">
          <Select value={limit} onValueChange={(v) => update('limit', v, '100')}>
            <SelectTrigger id="audit-limit" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {LIMITS.map((n) => (
                <SelectItem key={n} value={n}>
                  Last {n}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
      </form>
      <Loadable query={events} cols={5}>
        {(all) => {
          const list = all ?? []
          const f = filter.trim().toLowerCase()
          const shown = f ? list.filter((e) => [e.actor, e.action, e.target, target(e), e.detail, e.org].join(' ').toLowerCase().includes(f)) : list
          if (!shown.length)
            return list.length ? (
              <EmptyState title="Nothing matches the filter">Clear the filter to see every event.</EmptyState>
            ) : (
              <EmptyState title="No events yet">Changes and sign-ins are recorded here.</EmptyState>
            )
          return (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  {provider && <TableHead>Organization</TableHead>}
                  <TableHead>Who</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Target</TableHead>
                  <TableHead>Detail</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.map((e) => (
                  <TableRow key={e.id}>
                    <TableCell>
                      <Ago t={e.time} />
                    </TableCell>
                    {provider && <TableCell>{e.org || <span className="text-muted-foreground">Instance</span>}</TableCell>}
                    <TableCell>{e.actor}</TableCell>
                    <TableCell>
                      <Mono>{e.action}</Mono>
                    </TableCell>
                    <TableCell>{e.target && <Mono>{target(e)}</Mono>}</TableCell>
                    <TableCell className="whitespace-normal text-muted-foreground">{e.detail}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )
        }}
      </Loadable>
    </>
  )
}
