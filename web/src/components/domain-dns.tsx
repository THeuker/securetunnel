import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import type { Domain, DomainDNS, HostDNS, Resource } from '@/api/types.gen'
import type { Scope } from '@/App'
import { CopyButton, Mono } from '@/components/common'
import { api, enc, useGet } from '@/lib/api'
import { lapsedFor, pointRecord, problem, ready, type DnsRecord } from '@/lib/domains'
import { splitHost } from '@/lib/services'
import { useSession } from '@/lib/session'

// useDomainDNS keeps looking while something is still missing.
export function useDomainDNS(scope: Scope, name: string | null) {
  const path = `${scope.base}/domains/${enc(name ?? '')}/dns`
  return useQuery({
    queryKey: ['GET', path],
    enabled: name !== null,
    queryFn: () => api<DomainDNS>('GET', path),
    refetchInterval: (s) => (s.state.data && ready(s.state.data) ? false : 10_000),
  })
}

// RecordToAdd shows a DNS record the way DNS providers ask for it.
export function RecordToAdd({ record }: { record: DnsRecord }) {
  return (
    <dl className="grid grid-cols-[max-content_minmax(0,1fr)] items-center gap-x-6 gap-y-1.5 rounded-md border bg-background px-4 py-3 text-sm">
      <dt className="text-muted-foreground">Type</dt>
      <dd className="min-h-8 content-center">
        <Mono>{record.type}</Mono>
      </dd>
      {(['name', 'value'] as const).map((k) => (
        <div key={k} className="contents">
          <dt className="text-muted-foreground">{k === 'name' ? 'Name' : 'Value'}</dt>
          <dd className="flex items-center justify-between gap-3">
            <Mono>{record[k]}</Mono>
            <CopyButton text={record[k]} label={`Copy ${k}`} />
          </dd>
        </div>
      ))}
    </dl>
  )
}

export interface Address {
  domain: string
  host?: HostDNS
  lapsed: boolean // the domain is no longer verified, so the service is off
  problem: string
  busy: boolean // the name is right, and its certificate on the way
}

// useAddress says whether a service's address under an own domain works.
export function useAddress(scope: Scope, r: Resource): Address {
  const { settings } = useSession()
  const domains = useGet<Domain[]>(r.hostname ? `${scope.base}/domains` : null)
  const domain = splitHost(r.hostname ?? '', (domains.data ?? []).filter((d) => d.verified).map((d) => d.name))?.domain ?? null
  const included = scope.kind === 'org' && settings.default_domain ? `${scope.org}.${settings.default_domain}` : ''
  const lapsed = lapsedFor(r.hostname, included, domains.data ?? [])
  const dns = useDomainDNS(scope, domain)
  const host = dns.data?.hosts.find((h) => h.hostname === r.hostname)
  return {
    domain: lapsed?.name ?? domain ?? '',
    lapsed: !!lapsed,
    host,
    problem: lapsed ? `${lapsed.name} is no longer verified, so this service is off.` : host && host.state !== 'unknown' ? problem(host, dns.data?.edge) : '',
    busy: host?.state === 'ok' && !host.certificate,
  }
}

export function AddressNotice({ scope, address: a }: { scope: Scope; address: Address }) {
  const { settings } = useSession()
  if (a.busy) return <p className="mt-4 pl-8 text-sm text-muted-foreground">Its address leads here. The certificate for it is on its way, which usually takes a minute.</p>
  if (a.lapsed)
    return (
      <p className="mt-4 pl-8 text-sm">
        {a.problem} Add its TXT record again under{' '}
        <Link to={`${scope.base}/domains`} className="text-primary underline-offset-4 hover:underline">
          Domains
        </Link>
        .
      </p>
    )
  if (!a.problem || !a.host) return null
  // The domain itself is not covered by a wildcard.
  const record = pointRecord(a.host.hostname === a.domain ? a.domain : `*.${a.domain}`, settings.edge_host ?? '')
  return (
    <div className="mt-4 space-y-3 pl-8 text-sm">
      <p>{a.problem}</p>
      {a.host.state === 'missing' && settings.edge_host && (
        <>
          <p>Add this record at your DNS provider:</p>
          <RecordToAdd record={record} />
        </>
      )}
      <p className="text-muted-foreground">
        We keep checking. See{' '}
        <Link to={`${scope.base}/domains`} className="text-primary underline-offset-4 hover:underline">
          Domains
        </Link>{' '}
        for all of them.
      </p>
    </div>
  )
}
