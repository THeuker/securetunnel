// What people publish, and how the address they type becomes a target.

export type ServiceKind = 'web' | 'ssh' | 'rdp' | 'tcp' | 'udp'

export const SERVICE_KINDS: { id: ServiceKind; title: string; text: string; example: string; name: string; port?: number }[] = [
  { id: 'web', title: 'A web app', text: 'Opens in the browser.', example: '192.168.1.10:8080', name: 'Wiki' },
  { id: 'ssh', title: 'SSH', text: 'A server’s command line.', example: '192.168.1.20', name: 'Server', port: 22 },
  { id: 'rdp', title: 'Remote desktop', text: 'A Windows computer.', example: '192.168.1.30', name: 'Desktop', port: 3389 },
  { id: 'tcp', title: 'Another TCP service', text: 'Such as a database.', example: '192.168.1.40:5432', name: 'Database' },
  { id: 'udp', title: 'A UDP service', text: 'Such as a VPN, a phone system or a game server. No sign-in.', example: '192.168.1.50:51820', name: 'VPN' },
]

export interface Target {
  target: string // host:port
  scheme: 'http' | 'https'
}

const HTTPS_PORTS = ['443', '8443', '9443']

// parseTarget reads what someone copies from their browser or knows by
// heart: "http://192.168.1.10:8123/lovelace", "nas.local" or "10.0.0.5:22".
// It returns a sentence when that is not an address.
export function parseTarget(input: string, kind: ServiceKind): Target | string {
  const m = /^(?:([a-z][a-z0-9+.-]*):\/\/)?(?:[^/@]*@)?(\[[0-9a-f:.]+\]|[^\s/:?#[\]]+)(?::(\d+))?(?:[/?#].*)?$/i.exec(input.trim())
  if (!m) return 'Enter an address such as 192.168.1.10:8080.'
  const [, proto = '', host, typed] = m
  const known = proto.toLowerCase()
  if (kind === 'web' && known && known !== 'http' && known !== 'https') return `${proto}:// is not a web address.`
  const fixed = SERVICE_KINDS.find((k) => k.id === kind)?.port
  const port = typed ?? (kind === 'web' ? (known === 'https' ? '443' : '80') : fixed && String(fixed))
  if (!port) return `Add the port, such as ${SERVICE_KINDS.find((k) => k.id === kind)?.example}.`
  if (Number(port) < 1 || Number(port) > 65535) return 'The port must be between 1 and 65535.'
  const scheme = kind === 'web' && (known === 'https' || (!known && HTTPS_PORTS.includes(port))) ? 'https' : 'http'
  return { target: `${host.toLowerCase()}:${Number(port)}`, scheme }
}

// showTarget is the text that parseTarget reads back as the same target.
export function showTarget(t: { target: string; scheme?: string; type?: string }): string {
  if (t.type === 'tcp' || t.type === 'udp') return t.target
  const port = t.target.slice(t.target.lastIndexOf(':') + 1)
  if (t.scheme === 'https') return 'https://' + t.target
  return HTTPS_PORTS.includes(port) ? 'http://' + t.target : t.target
}

// isLoopback says whether a target means "this machine", which for a
// connector in a container is only the container.
export const isLoopback = (target: string) => /^(localhost|127\.|\[::1\])/i.test(target)

// freeName returns base, or base-2, base-3, ... when it is taken.
export function freeName(base: string, taken: string[]): string {
  for (let i = 1; ; i++) {
    const n = i === 1 ? base : `${base}-${i}`
    if (!taken.includes(n)) return n
  }
}
