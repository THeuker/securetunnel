import type { Resource } from '@/api/types.gen'
import { list } from '@/lib/api'

// Who may open a service, as the console asks it. Simple covers sign-in,
// people and addresses; Advanced adds groups, service tokens and policies.
export interface Access {
  signIn: boolean
  everyone: boolean // of the organization, once signed in
  people: string // emails and domains
  groups: string
  guests: string // emails and domains of people without an account
  pin: string // a new one
  pinId: string // of the one it has
  tokens: string
  limit: boolean // to addresses
  addresses: string
  policyOnly: boolean
}

export const DEFAULT_ACCESS: Access = { signIn: true, everyone: true, people: '', groups: '', guests: '', pin: '', pinId: '', tokens: '', limit: false, addresses: '', policyOnly: false }

const join = (l?: string[] | null) => (l ?? []).join(', ')

export function accessOf(r: Resource): Access {
  const people = join([...(r.allow_emails ?? []), ...(r.allow_domains ?? [])])
  const groups = join(r.allow_groups)
  return {
    signIn: r.access !== 'public',
    everyone: !people && !groups,
    people,
    groups,
    guests: join(r.allow_guests),
    pin: '',
    pinId: r.pin_id ?? '',
    tokens: join(r.allow_service_tokens),
    limit: !!r.allow_ips?.length,
    addresses: join(r.allow_ips?.map(showAddress)),
    policyOnly: r.policy_only ?? false,
  }
}

// needsAdvanced says whether a service uses something Simple does not show.
export const needsAdvanced = (a: Access) => a.signIn && (a.policyOnly || !!a.groups || !!a.tokens)

// accessFields are the settings to save. Every one is set, so what was
// there before is replaced.
export function accessFields(a: Access) {
  const out = {
    access: a.signIn ? 'sso' : 'public',
    allow_emails: [] as string[],
    allow_domains: [] as string[],
    allow_groups: [] as string[],
    allow_guests: [] as string[],
    pin: '',
    pin_id: '',
    allow_service_tokens: [] as string[],
    allow_ips: a.limit ? list(a.addresses) : [],
    policy_only: a.signIn && a.policyOnly,
  }
  if (!a.signIn || a.policyOnly) return out
  out.allow_service_tokens = list(a.tokens)
  // The ID keeps the PIN it has; a new PIN replaces it.
  if (a.pin.trim()) out.pin = a.pin.trim()
  else out.pin_id = a.pinId
  out.allow_guests = list(a.guests).map((g) => g.replace(/^@/, ''))
  if (a.everyone) return out
  for (const p of list(a.people)) {
    if (p.indexOf('@') > 0) out.allow_emails.push(p)
    else out.allow_domains.push(p.replace(/^@/, ''))
  }
  // Groups are separated by commas only: their names may have spaces.
  out.allow_groups = a.groups
    .split(',')
    .map((g) => g.trim())
    .filter(Boolean)
  return out
}

// accessProblem says what is missing. An empty list would mean everyone,
// which is never what choosing "only these people" was for.
export function accessProblem(a: Access): string {
  if (a.signIn && !a.policyOnly && !a.everyone && !list(a.people).length && !a.groups.replace(/[\s,]/g, '')) return 'Say who may open it, or choose everyone.'
  if (a.signIn && !a.policyOnly && a.pin.trim() && a.pin.replace(/[\s-]/g, '').length < 8) return 'The PIN needs at least 8 digits or letters.'
  if (a.limit && !list(a.addresses).length) return 'Add at least one address, or turn the limit off.'
  return ''
}

// newPin makes a PIN of 8 digits, shown as 1234 5678.
export function newPin(): string {
  const n = new Uint32Array(1)
  // Past the last multiple of 10^8, some PINs would come up more often.
  do crypto.getRandomValues(n)
  while (n[0] >= 4_200_000_000)
  const s = String(n[0] % 100_000_000).padStart(8, '0')
  // The server refuses one that is too easy to guess.
  if (new Set(s).size < 4 || '0123456789876543210'.includes(s)) return newPin()
  return `${s.slice(0, 4)} ${s.slice(4)}`
}

// showAddress drops the prefix length that means a single address.
export const showAddress = (a: string) => a.replace(a.includes(':') ? /\/128$/ : /\/32$/, '')

// describeAccess says in words who can open a service.
export function describeAccess(r: Resource): { who: string; from: string } {
  const from = r.allow_ips?.length ? 'From ' + r.allow_ips.map(showAddress).join(', ') : 'From any address'
  if (r.access === 'public') return { who: 'Anyone, without signing in', from }
  if (r.policy_only) return { who: 'Whoever the policies let in', from }
  const people = [...(r.allow_emails ?? []), ...(r.allow_domains ?? []).map((d) => 'anyone at ' + d)]
  if (r.allow_groups?.length) people.push((r.allow_groups.length > 1 ? 'groups ' : 'group ') + r.allow_groups.join(', '))
  let who = people.length ? people.join(', ') : 'Everyone who signs in'
  if (r.allow_guests?.length) who += ', and guests ' + r.allow_guests.join(', ')
  if (r.pin_id) who += ', and anyone with the PIN'
  if (r.allow_service_tokens?.length) who += ', and tokens ' + r.allow_service_tokens.join(', ')
  return { who: who[0].toUpperCase() + who.slice(1), from }
}
