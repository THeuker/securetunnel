import type { IdentityProvider } from '@/api/types.gen'

// What setup asks. Shared by the wizard and the General page.

export type AccountType = 'solo' | 'company' | 'msp'

export const ACCOUNT_TYPES: { id: AccountType; title: string; text: string }[] = [
  { id: 'solo', title: 'Just me', text: 'My own apps and servers, at home or in the cloud.' },
  { id: 'company', title: 'My company', text: 'Apps and servers that colleagues need to reach.' },
  { id: 'msp', title: 'My customers', text: 'I manage networks for other companies. Each customer gets an organization of its own.' },
]

export type ProviderKind = 'microsoft' | 'google' | 'other'

const GOOGLE = 'https://accounts.google.com'
const ENTRA = /^https:\/\/login\.microsoftonline\.com\/([^/]+)\/v2\.0\/?$/

export function providerKind(issuer: string): ProviderKind {
  if (ENTRA.test(issuer)) return 'microsoft'
  return issuer.replace(/\/$/, '') === GOOGLE ? 'google' : 'other'
}

export const tenantOf = (issuer: string) => ENTRA.exec(issuer)?.[1] ?? ''

export interface ProviderForm {
  tenant: string
  issuer: string
  client: string
  secret: string
  expires: string
}

// providerBody turns the wizard's form into what the server saves: the same
// settings as "st admin PUT /v1/provider/identity-provider".
export function providerBody(kind: ProviderKind, v: ProviderForm): IdentityProvider {
  const issuer = kind === 'microsoft' ? `https://login.microsoftonline.com/${v.tenant.trim()}/v2.0` : kind === 'google' ? GOOGLE : v.issuer.trim()
  const p: IdentityProvider = { issuer, client_id: v.client.trim() }
  if (v.secret) p.client_secret = v.secret.trim()
  if (v.expires && kind !== 'google') p.secret_expires = v.expires
  return p
}
