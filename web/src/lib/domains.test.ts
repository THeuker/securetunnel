import { expect, test } from 'vitest'
import type { Domain, DomainDNS } from '@/api/types.gen'
import { lapsedFor, pointRecord, problem, ready } from './domains'

test('the record follows what the edge is', () => {
  expect(pointRecord('*.acme.com', 'edge.example.com')).toEqual({ type: 'CNAME', name: '*.acme.com', value: 'edge.example.com' })
  expect(pointRecord('*.acme.com', '203.0.113.7').type).toBe('A')
  expect(pointRecord('*.acme.com', '2001:db8::1').type).toBe('AAAA')
})

test('a domain is ready when every name works', () => {
  const ok = { hostname: 'a.acme.com', state: 'ok', certificate: true }
  const d: DomainDNS = { proven: true, wildcard: { ...ok, hostname: '*.acme.com' }, hosts: [ok] }
  expect(ready(d)).toBe(true)
  expect(ready({ ...d, proven: false })).toBe(false)
  expect(ready({ ...d, wildcard: { ...ok, state: 'missing' } })).toBe(false)
  expect(ready({ ...d, hosts: [{ ...ok, certificate: false }] })).toBe(false)
})

test('a domain that is no longer verified turns its services off', () => {
  const gone: Domain = { name: 'acme.com', verified: false, lapsed_at: '2030-01-01T00:00:00Z' }
  expect(lapsedFor('wiki.acme.com', 'acme.test', [gone])).toBe(gone)
  expect(lapsedFor('acme.com', 'acme.test', [gone])).toBe(gone)
  expect(lapsedFor('notacme.com', 'acme.test', [gone])).toBeUndefined()
  expect(lapsedFor(undefined, 'acme.test', [gone])).toBeUndefined()
  expect(lapsedFor('wiki.acme.com', '', [{ ...gone, lapsed_at: undefined }])).toBeUndefined()
  // Another domain, or the included one, still covers it.
  expect(lapsedFor('a.apps.acme.com', '', [gone, { name: 'apps.acme.com', verified: true }])).toBeUndefined()
  expect(lapsedFor('a.x.acme.com', 'x.acme.com', [gone])).toBeUndefined()
})

test('a wrong record is named with where it leads', () => {
  expect(problem({ hostname: 'a.acme.com', state: 'ok', certificate: false })).toBe('')
  expect(problem({ hostname: 'a.acme.com', state: 'elsewhere', found: ['203.0.113.9'], certificate: false }, ['203.0.113.7'])).toContain('leads to 203.0.113.9 instead of 203.0.113.7')
})
