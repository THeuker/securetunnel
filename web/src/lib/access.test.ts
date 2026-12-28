import { expect, test } from 'vitest'
import type { Resource } from '@/api/types.gen'
import { accessFields, accessOf, accessProblem, DEFAULT_ACCESS, describeAccess, needsAdvanced, newPin } from '@/lib/access'

const base: Resource = { name: 'wiki', type: 'http', site: 'home', target: 'a:80', access: 'sso' }
const none = { allow_emails: [], allow_domains: [], allow_groups: [], allow_guests: [], pin: '', pin_id: '', allow_service_tokens: [], allow_ips: [], policy_only: false }

test('a new service asks everyone in the organization to sign in', () => {
  expect(accessFields(DEFAULT_ACCESS)).toEqual({ ...none, access: 'sso' })
  expect(accessProblem(DEFAULT_ACCESS)).toBe('')
})

test('sign-in and addresses combine', () => {
  const a = { ...DEFAULT_ACCESS, everyone: false, people: 'ana@acme.com, acme.org @acme.net', limit: true, addresses: '203.0.113.7' }
  expect(accessFields(a)).toEqual({ ...none, access: 'sso', allow_emails: ['ana@acme.com'], allow_domains: ['acme.org', 'acme.net'], allow_ips: ['203.0.113.7'] })
  expect(accessFields({ ...a, signIn: false })).toEqual({ ...none, access: 'public', allow_ips: ['203.0.113.7'] })
})

test('a PIN is kept, replaced or removed', () => {
  const had = accessOf({ name: 'a', type: 'http', site: 's', target: 't:1', access: 'sso', pin_id: 'pin_1' })
  expect(accessFields(had)).toMatchObject({ pin: '', pin_id: 'pin_1' })
  expect(accessFields({ ...had, pin: ' 1234 5679 ' })).toMatchObject({ pin: '1234 5679', pin_id: '' })
  expect(accessFields({ ...had, pinId: '' })).toMatchObject({ pin: '', pin_id: '' })
  expect(accessFields({ ...had, pin: '12345679', signIn: false })).toMatchObject({ pin: '', pin_id: '' })
  expect(accessProblem({ ...had, pin: '12-34' })).toMatch(/8 digits/)
  for (let i = 0; i < 5000; i++) {
    const pin = newPin()
    expect(pin).toMatch(/^\d{4} \d{4}$/)
    expect(new Set(pin.replace(' ', '')).size).toBeGreaterThan(3)
  }
})

test('guests come next to everyone, and go when sign-in does', () => {
  const a = { ...DEFAULT_ACCESS, guests: 'ada@supplier.com, @partner.com' }
  expect(accessFields(a)).toEqual({ ...none, access: 'sso', allow_guests: ['ada@supplier.com', 'partner.com'] })
  expect(accessFields({ ...a, signIn: false })).toEqual({ ...none, access: 'public' })
  expect(needsAdvanced(a)).toBe(false)
})

test('switched-off parts are not saved', () => {
  expect(accessFields({ ...DEFAULT_ACCESS, people: 'ana@acme.com', groups: 'ops', addresses: '203.0.113.7' })).toEqual({ ...none, access: 'sso' })
})

test('an empty choice is a mistake, not everyone', () => {
  expect(accessProblem({ ...DEFAULT_ACCESS, everyone: false, people: ' , ' })).not.toBe('')
  expect(accessProblem({ ...DEFAULT_ACCESS, everyone: false, groups: 'ops' })).toBe('')
  expect(accessProblem({ ...DEFAULT_ACCESS, limit: true })).not.toBe('')
  expect(accessProblem({ ...DEFAULT_ACCESS, everyone: false, signIn: false })).toBe('')
})

test.each([
  {},
  { allow_emails: ['ana@acme.com'], allow_domains: ['acme.org'] },
  { allow_groups: ['Domain Admins', 'ops'], allow_service_tokens: ['job'] },
  { allow_service_tokens: ['job'] },
  { allow_guests: ['ada@supplier.com', 'partner.com'] },
  { policy_only: true, allow_ips: ['10.0.0.0/8'] },
  { access: 'public', allow_ips: ['2001:db8::/64'] },
])('opening and saving changes nothing: %j', (part) => {
  const r = { ...base, ...none, ...part }
  expect({ ...r, ...accessFields(accessOf(r)) }).toEqual(r)
})

test('what Simple cannot show opens in Advanced', () => {
  expect(needsAdvanced(accessOf(base))).toBe(false)
  expect(needsAdvanced(accessOf({ ...base, allow_ips: ['10.0.0.0/8'], allow_emails: ['a@b.c'] }))).toBe(false)
  expect(needsAdvanced(accessOf({ ...base, allow_groups: ['ops'] }))).toBe(true)
  expect(needsAdvanced(accessOf({ ...base, policy_only: true }))).toBe(true)
})

test('in words', () => {
  expect(describeAccess(base)).toEqual({ who: 'Everyone who signs in', from: 'From any address' })
  expect(describeAccess({ ...base, allow_domains: ['acme.com'], allow_groups: ['ops'], allow_ips: ['203.0.113.7/32', '2001:db8::/64'] })).toEqual({
    who: 'Anyone at acme.com, group ops',
    from: 'From 203.0.113.7, 2001:db8::/64',
  })
  expect(describeAccess({ ...base, allow_guests: ['ada@supplier.com'] }).who).toBe('Everyone who signs in, and guests ada@supplier.com')
  expect(describeAccess({ ...base, access: 'public' }).who).toBe('Anyone, without signing in')
})
