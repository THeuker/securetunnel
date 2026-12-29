import type { Connector, Edge, EdgeDNS, EdgesDNS } from '@/api/types.gen'
import { pointRecord, type DnsRecord } from '@/lib/domains'

// hostOf is a host:port without the usual port.
export function hostOf(address?: string): string {
  const m = /^(.*):443$/.exec(address ?? '')
  return m ? m[1].replace(/^\[|\]$/g, '') : (address ?? '')
}

// waitingText names the connectors without a tunnel to an edge.
export function waitingText(e: Edge): string {
  const all = e.waiting ?? []
  const names = (l: typeof all) => l.map((c) => `${c.name} (${c.org})`).join(', ')
  const old = all.filter((c) => c.old)
  const rest = all.filter((c) => !c.old)
  const more = (e.waiting_count ?? 0) - all.length
  return [old.length && `Update first: ${names(old)}.`, rest.length && `No tunnel yet: ${names(rest)}.`, more > 0 && `And ${more} more.`].filter(Boolean).join(' ')
}

export interface Step {
  text: string
  done: boolean
}

// readiness is what an edge needs before visitors may be sent to it.
export function readiness(e: Edge | undefined): Step[] {
  const missing = e?.no_certificates
  return [
    { text: 'The edge is running and up to date', done: !!e?.last_seen && e.config_current },
    { text: missing?.length ? `It has the certificates, except for ${missing.slice(0, 3).join(', ')}${missing.length > 3 ? ` and ${missing.length - 3} more` : ''}` : 'It has the certificates', done: !!e && missing !== undefined && missing.length === 0 },
    { text: e?.waiting_count ? `Every connector has a tunnel to it. ${waitingText(e)}` : 'Every connector has a tunnel to it', done: !!e?.last_seen && !e.waiting_count },
  ]
}

// recordsFor are the records that send visitors to an edge as well.
export function recordsFor(dns: EdgesDNS, e: EdgeDNS): DnsRecord[] {
  return dns.names.flatMap((n) => e.addresses.map((a) => pointRecord(n, a)))
}

// tunnelText says to which edges a connector has a tunnel.
export function tunnelText(c: Connector): string {
  const all = Object.entries(c.edges ?? {})
  if (!c.tunnels) return all.length > 1 ? 'No tunnel to any edge' : 'No tunnel to the edge'
  if (all.length < 2) return c.tunnels === 1 ? '1 tunnel to the edge' : `${c.tunnels} tunnels to the edge`
  const missing = all.filter(([, n]) => !n).map(([name]) => name)
  return missing.length ? `No tunnel to ${missing.sort().join(' and ')}` : `Connected to all ${all.length} edges`
}
