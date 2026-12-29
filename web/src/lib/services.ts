import type { Resource } from '@/api/types.gen'

// labelOf is what people call a service. One without a label, from the API
// or an older version, goes by its name.
export const labelOf = (r: Resource) => r.label || r.name

// labels maps the names of services to what people call them. Where several
// share a label, the address tells them apart. The caller falls back to the
// name for a service that no longer exists.
export function labels(resources: Resource[] | null | undefined): Record<string, string | undefined> {
  const rs = resources ?? []
  const count: Record<string, number> = {}
  for (const r of rs) count[labelOf(r)] = (count[labelOf(r)] ?? 0) + 1
  return Object.fromEntries(rs.map((r) => [r.name, count[labelOf(r)] > 1 ? `${labelOf(r)} (${r.hostname || `:${r.listen_port}`})` : labelOf(r)]))
}

// ANY stands for a domain that is not in the list, on a server that takes
// every hostname.
export const ANY = '*'

export interface Address {
  sub: string
  domain: string
}

// splitHost takes a hostname apart at the longest of the domains that it is
// under, or returns undefined.
export function splitHost(host: string, domains: string[]): Address | undefined {
  const domain = domains.filter((d) => host === d || host.endsWith('.' + d)).sort((a, b) => b.length - a.length)[0]
  return domain === undefined ? undefined : { sub: host.slice(0, -domain.length - 1), domain }
}

export function joinHost(a: Address): string {
  if (a.domain === ANY) return a.sub
  return a.sub ? `${a.sub}.${a.domain}` : a.domain
}
