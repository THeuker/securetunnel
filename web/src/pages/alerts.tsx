import { Link } from 'react-router'
import type { Alert } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Ago, EmptyState, Loadable, PageHeader, Sub } from '@/components/common'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useGet } from '@/lib/api'
import { absolute } from '@/lib/format'

export const ALERT_KINDS: [string, string][] = [
  ['connector.offline', 'Connector offline'],
  ['connector.no_tunnel', 'Connector without a tunnel'],
  ['edge.offline', 'Edge offline'],
  ['config.rejected', 'Config rejected'],
  ['certificate.expiring', 'Certificate about to expire'],
  ['secret.expiring', 'Sign-in secret expiring'],
  ['domain.lapsed', 'Domain no longer verified'],
]

export const kindLabel = (k: string) => ALERT_KINDS.find(([v]) => v === k)?.[1] ?? k

function lasted(a: Alert) {
  if (!a.resolved_at) return ''
  const m = Math.round((Date.parse(a.resolved_at) - Date.parse(a.opened_at)) / 60000)
  if (m < 1) return 'under a minute'
  if (m < 120) return `${m} minute${m === 1 ? '' : 's'}`
  const h = Math.round(m / 60)
  return h < 48 ? `${h} hours` : `${Math.round(h / 24)} days`
}

export function AlertsPage({ scope }: { scope: Scope }) {
  const alerts = useGet<Alert[]>(`${scope.base}/alerts?limit=200`, { refetchInterval: 30_000 })
  const provider = scope.kind === 'provider'
  return (
    <>
      <PageHeader
        title="Alerts"
        description={
          provider
            ? 'What is wrong in every organization and on the edges, checked every minute. Notifications go to the channels under Notifications.'
            : 'What is wrong in this organization, checked every minute. Notifications go to the channels under Notifications.'
        }
      />
      <Loadable query={alerts} cols={5}>
        {(list) => {
          const open = list.filter((a) => !a.resolved_at)
          const done = list.filter((a) => a.resolved_at)
          return (
            <div className="space-y-10">
              <section aria-labelledby="alerts-open">
                <h3 id="alerts-open" className="mb-3 font-semibold">
                  Open
                </h3>
                {!open.length ? (
                  <EmptyState title="Nothing is wrong">Connectors, edges and sign-in secrets all check out.</EmptyState>
                ) : (
                  <AlertTable list={open} provider={provider} />
                )}
              </section>
              {done.length > 0 && (
                <section aria-labelledby="alerts-resolved">
                  <h3 id="alerts-resolved" className="mb-3 font-semibold">
                    Resolved
                  </h3>
                  <AlertTable list={done} provider={provider} />
                </section>
              )}
            </div>
          )
        }}
      </Loadable>
    </>
  )
}

function AlertTable({ list, provider }: { list: Alert[]; provider: boolean }) {
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Alert</TableHead>
          {provider && <TableHead>Organization</TableHead>}
          <TableHead>What</TableHead>
          <TableHead>Opened</TableHead>
          <TableHead>Resolved</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {list.map((a) => (
          <TableRow key={a.id}>
            <TableCell className={a.resolved_at ? 'font-medium' : 'font-medium text-destructive'}>
              {kindLabel(a.kind)}
              <Sub>{a.label}</Sub>
            </TableCell>
            {provider && <TableCell>{a.org || <span className="text-muted-foreground">Provider</span>}</TableCell>}
            <TableCell className="max-w-md whitespace-normal">
              <span className="text-sm">{a.detail}</span>
              {a.link && (
                <Sub>
                  <Link to={a.link} className="underline underline-offset-4">
                    Go to the page
                  </Link>
                </Sub>
              )}
            </TableCell>
            <TableCell>
              <Ago t={a.opened_at} />
            </TableCell>
            <TableCell>
              {a.resolved_at ? (
                <>
                  <time dateTime={a.resolved_at} title={absolute(a.resolved_at)} className="whitespace-nowrap">
                    After {lasted(a)}
                  </time>
                </>
              ) : (
                <span className="text-muted-foreground">Still open</span>
              )}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
