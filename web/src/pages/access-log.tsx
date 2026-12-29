import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import type { AccessEvent, Resource } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Ago, EmptyState, Field, Loadable, Mono, PageHeader, SelectField } from '@/components/common'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useGet } from '@/lib/api'
import { labels } from '@/lib/services'

const SHOW: [string, string][] = [
  ['all', 'Everything'],
  ['refused', 'Refused'],
  ['failed', 'Failed'],
  ['opened', 'Opened'],
]
const LIMIT = 200

function Outcome({ e }: { e: AccessEvent }) {
  if (e.outcome === 'refused') return <Badge variant="secondary">Refused</Badge>
  if (e.outcome === 'failed') return <Badge variant="destructive">Failed</Badge>
  return <Badge variant="outline">Opened</Badge>
}

// detail says why, or what the app answered when that was an error.
function detail(e: AccessEvent): string {
  if (e.reason) return e.reason
  if (e.outcome === 'opened' && (e.status ?? 0) >= 400) return `The service answered ${e.status}`
  return ''
}

// AccessLogPage shows who used an organization's services, who was refused
// and what failed. The filters live in the URL.
export function AccessLogPage({ scope }: { scope: Scope }) {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const show = SHOW.some(([id]) => id === params.get('show')) ? params.get('show')! : 'all'
  const service = params.get('service') ?? ''
  const update = (k: string, v: string) =>
    setParams(
      (old) => {
        const next = new URLSearchParams(old)
        if (v && v !== 'all') next.set(k, v)
        else next.delete(k)
        return next
      },
      { replace: true },
    )
  // The server searches, so wait until the typing stops.
  const [text, setText] = useState(q)
  useEffect(() => {
    if (text.trim() === q) return
    const t = setTimeout(() => update('q', text.trim()), 300)
    return () => clearTimeout(t)
  })
  const ask = new URLSearchParams({ limit: String(LIMIT) })
  if (q) ask.set('q', q)
  if (show !== 'all') ask.set('outcome', show)
  if (service) ask.set('resource', service)
  const events = useGet<AccessEvent[]>(`${scope.base}/access-log?${ask}`, { refetchInterval: 10_000 })
  const resources = useGet<Resource[]>(`${scope.base}/resources`)
  const label = labels(resources.data)
  const names = [...new Set([...Object.keys(label), ...(service ? [service] : [])])]
    .map((n): [string, string] => [n, label[n] ?? n])
    .sort((a, b) => a[1].localeCompare(b[1]))
  const filtered = !!q || show !== 'all' || !!service
  return (
    <>
      <PageHeader title="Access log" description="Who used your services, who was refused and what failed, newest first. New visits show within seconds." />
      <form role="search" className="mb-6 grid max-w-4xl gap-4 sm:grid-cols-[minmax(0,1fr)_12rem_12rem]" onSubmit={(e) => e.preventDefault()}>
        <Field id="access-q" label="Search">
          <Input id="access-q" type="search" placeholder="alice@example.com, 203.0.113.7" autoComplete="off" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
        </Field>
        <SelectField id="access-show" label="Show" value={show} onChange={(v) => update('show', v)} options={SHOW} />
        <SelectField id="access-service" label="Service" value={service || 'all'} onChange={(v) => update('service', v)} options={[['all', 'All services'], ...names]} />
      </form>
      <Loadable query={events} cols={6}>
        {(all) => {
          const list = all ?? []
          if (!list.length)
            return filtered ? (
              <EmptyState title="Nothing matches">Change the search or the filters to see more.</EmptyState>
            ) : (
              <EmptyState title="No visits yet">When someone opens a service, or is refused, it shows here.</EmptyState>
            )
          return (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Time</TableHead>
                    <TableHead>Result</TableHead>
                    <TableHead>Service</TableHead>
                    <TableHead>Who</TableHead>
                    <TableHead>From</TableHead>
                    <TableHead>Detail</TableHead>
                    <TableHead className="text-right">Requests</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {list.map((e) => (
                    <TableRow key={e.id}>
                      <TableCell>
                        <Ago t={e.until} />
                      </TableCell>
                      <TableCell>
                        <Outcome e={e} />
                      </TableCell>
                      <TableCell className="font-medium">{label[e.resource] ?? e.resource}</TableCell>
                      <TableCell>{e.who || <span className="text-muted-foreground">Not signed in</span>}</TableCell>
                      <TableCell>{e.client ? <Mono>{e.client}</Mono> : <span className="text-muted-foreground">Many addresses</span>}</TableCell>
                      <TableCell className="min-w-56 break-words whitespace-normal text-muted-foreground">
                        {detail(e)}
                        {e.path && <Mono className="block break-all">{e.path}</Mono>}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{e.count}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {list.length === LIMIT && <p className="mt-4 text-sm text-muted-foreground">These are the newest {LIMIT}. Search or filter to find older ones.</p>}
            </>
          )
        }}
      </Loadable>
    </>
  )
}
