import { describe, expect, it } from 'vitest'
import { never, relative } from '@/lib/format'
import { shortName } from '@/lib/names'
import { can, isStaff, list } from '@/lib/api'
import type { Whoami } from '@/api/types.gen'

describe('relative', () => {
  const now = Date.parse('2026-12-21T12:00:00Z')
  it.each([
    ['2026-12-21T11:59:50Z', 'just now'],
    ['2026-12-21T11:55:00Z', '5 minutes ago'],
    ['2026-12-21T09:00:00Z', '3 hours ago'],
    ['2026-12-19T12:00:00Z', '2 days ago'],
    ['2026-12-23T12:00:00Z', 'in 2 days'],
  ])('%s is %s', (t, want) => expect(relative(t, now)).toBe(want))
})

describe('never', () => {
  it('treats empty and Go zero times as missing', () => {
    expect(never('')).toBe(true)
    expect(never(undefined)).toBe(true)
    expect(never('0001-01-01T00:00:00Z')).toBe(true)
    expect(never('2026-12-21T12:00:00Z')).toBe(false)
  })
})

describe('roles', () => {
  const me = (role: string, org?: string) => ({ role, org }) as Whoami
  it('ranks viewer below operator below admin', () => {
    expect(can(me('operator'), 'viewer')).toBe(true)
    expect(can(me('operator'), 'operator')).toBe(true)
    expect(can(me('operator'), 'admin')).toBe(false)
    expect(can(me('bogus'), 'viewer')).toBe(false)
  })
  it('treats admins without an organization as provider staff', () => {
    expect(isStaff(me('viewer'))).toBe(true)
    expect(isStaff(me('admin', 'acme'))).toBe(false)
  })
})

describe('list', () => {
  it('splits on commas and spaces and drops blanks', () => {
    expect(list(' a@x.test, b@x.test ,,c ')).toEqual(['a@x.test', 'b@x.test', 'c'])
    expect(list('')).toEqual([])
  })
})

describe('shortName', () => {
  it.each([
    ['iAUTOMATION', 'iautomation'],
    ['Acme Corporation', 'acme-corporation'],
    ['Café & Co.', 'cafe-co'],
    ['  Müller GmbH  ', 'muller-gmbh'],
    ['Straße 42', 'strasse-42'],
    ["O'Brien’s IT", 'obriens-it'],
    ['--Acme--', 'acme'],
    ['日本', ''],
    ['', ''],
  ])('%j is %j', (name, want) => expect(shortName(name)).toBe(want))

  it('stays within 63 characters and never ends in a dash', () => {
    const s = shortName('a'.repeat(62) + ' b')
    expect(s).toBe('a'.repeat(62))
    expect(shortName('x'.repeat(100))).toHaveLength(63)
  })

  it('always gives a name the server accepts, or nothing', () => {
    for (const n of ['iAUTOMATION', 'Café & Co.', '¡Hola!', '123 Go', 'ÆØÅ', 'a—b', '.', 'Zoë’s Bar & Grill (NL)']) {
      expect(shortName(n)).toMatch(/^$|^[a-z0-9][a-z0-9-]{0,62}$/)
    }
  })
})
