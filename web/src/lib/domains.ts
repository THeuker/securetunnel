import type { Domain, DomainDNS, HostDNS } from '@/api/types.gen'

export interface DnsRecord {
  type: string
  name: string
  value: string
}

// pointRecord is the DNS record that makes name lead to the edge.
export function pointRecord(name: string, edge: string): DnsRecord {
  const type = /^\d+(\.\d+){3}$/.test(edge) ? 'A' : edge.includes(':') ? 'AAAA' : 'CNAME'
  return { type, name, value: edge }
}

// ready says whether every service has a working address, and new ones will.
export const ready = (d: DomainDNS) => d.proven && d.wildcard.state === 'ok' && d.hosts.every((h) => h.state === 'ok' && h.certificate)

// lapsedFor returns the domain that keeps a service off because it is no
// longer verified. The included domain needs no verification.
export function lapsedFor(host: string | undefined, included: string, domains: Domain[]): Domain | undefined {
  const under = (d: string) => !!d && (host === d || !!host?.endsWith('.' + d))
  if (!host || under(included) || domains.some((d) => d.verified && under(d.name))) return undefined
  return domains.find((d) => d.lapsed_at && under(d.name))
}

// problem says in words what is wrong with where a name leads, or ''.
export function problem(h: HostDNS, edge: string[] = []): string {
  if (h.state === 'missing') return `There is no DNS record for ${h.hostname} yet.`
  if (h.state === 'elsewhere')
    return `${h.hostname} leads to ${(h.found ?? []).join(' and ')} instead of ${edge.join(' or ')}. Change the record that is there now. If your DNS provider has a proxy for it, such as the orange cloud at Cloudflare, turn that off.`
  if (h.state === 'unknown') return `We could not look up ${h.hostname} just now.`
  return ''
}
