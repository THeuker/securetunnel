import { describe, expect, it } from 'vitest'
import type { Connector, Edge } from '@/api/types.gen'
import { hostOf, readiness, recordsFor, tunnelText, waitingText } from '@/lib/edges'

const edge: Edge = { id: '1', name: 'ams-2', status: 'active', created_at: '', last_seen: '2026-01-01T00:00:00Z', config_current: true, connectors: 2, ready: true, no_certificates: [] }

it.each([
  ['203.0.113.7:443', '203.0.113.7'],
  ['203.0.113.7:8443', '203.0.113.7:8443'],
  ['[2001:db8::1]:443', '2001:db8::1'],
  [undefined, ''],
])('hostOf %s', (a, want) => expect(hostOf(a)).toBe(want))

it('says which connectors are missing and which are too old', () => {
  const waiting = [
    { org: 'acme', site: 'hq', name: 'nas' },
    { org: 'globex', site: 'hq', name: 'nuc', old: true },
  ]
  expect(waitingText({ ...edge, waiting, waiting_count: 5 })).toBe('Update first: nuc (globex). No tunnel yet: nas (acme). And 3 more.')
})

describe('readiness', () => {
  const done = (e?: Edge) => readiness(e).map((s) => s.done)
  it('starts with nothing', () => expect(done()).toEqual([false, false, false]))
  it('is complete', () => expect(done(edge)).toEqual([true, true, true]))
  it('waits for certificates, also when the edge does not say', () => {
    expect(done({ ...edge, no_certificates: ['a.test'] })).toEqual([true, false, true])
    expect(done({ ...edge, no_certificates: undefined })).toEqual([true, false, true])
  })
  it('waits for connectors', () => expect(done({ ...edge, waiting_count: 1 })).toEqual([true, true, false]))
})

it('gives a record for each name and address', () => {
  const dns = { names: ['*.st.example.com', 'auth.example.com'], edges: [] }
  expect(recordsFor(dns, { name: 'ams-2', state: 'out', addresses: ['203.0.113.7', '2001:db8::1'] }).map((r) => `${r.name} ${r.type} ${r.value}`)).toEqual([
    '*.st.example.com A 203.0.113.7',
    '*.st.example.com AAAA 2001:db8::1',
    'auth.example.com A 203.0.113.7',
    'auth.example.com AAAA 2001:db8::1',
  ])
})

it.each([
  [{ tunnels: 1 }, '1 tunnel to the edge'],
  [{ tunnels: 0 }, 'No tunnel to the edge'],
  [{ tunnels: 1, edges: { 'built-in': 1 } }, '1 tunnel to the edge'],
  [{ tunnels: 2, edges: { 'built-in': 1, ams: 1 } }, 'Connected to all 2 edges'],
  [{ tunnels: 1, edges: { 'built-in': 1, ams: 0 } }, 'No tunnel to ams'],
  [{ tunnels: 0, edges: { 'built-in': 0, ams: 0 } }, 'No tunnel to any edge'],
])('tunnelText %j', (c, want) => expect(tunnelText(c as unknown as Connector)).toBe(want))
