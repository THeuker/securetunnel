import { expect, test } from 'vitest'
import { freeName, isLoopback, parseTarget, showTarget } from '@/lib/target'

test.each([
  ['192.168.1.10:8123', 'web', '192.168.1.10:8123', 'http'],
  ['http://192.168.1.10:8123/lovelace?x=1', 'web', '192.168.1.10:8123', 'http'],
  [' https://NAS.local ', 'web', 'nas.local:443', 'https'],
  ['nas.local', 'web', 'nas.local:80', 'http'],
  ['10.0.0.5:8443', 'web', '10.0.0.5:8443', 'https'],
  ['http://10.0.0.5:8443', 'web', '10.0.0.5:8443', 'http'],
  ['[fd00::5]:3000', 'web', '[fd00::5]:3000', 'http'],
  ['10.0.0.22', 'ssh', '10.0.0.22:22', 'http'],
  ['ssh://root@10.0.0.22:2222', 'ssh', '10.0.0.22:2222', 'http'],
  ['pc-12', 'rdp', 'pc-12:3389', 'http'],
  ['db:5432', 'tcp', 'db:5432', 'http'],
  ['10.0.0.5:51820', 'udp', '10.0.0.5:51820', 'http'],
] as const)('%s as %s', (input, kind, target, scheme) => {
  expect(parseTarget(input, kind)).toEqual({ target, scheme })
})

test.each([
  ['', 'web'],
  ['two words', 'web'],
  ['ftp://10.0.0.5', 'web'],
  ['10.0.0.5', 'tcp'],
  ['10.0.0.5', 'udp'],
  ['10.0.0.5:0', 'web'],
  ['10.0.0.5:70000', 'web'],
  ['fd00::5', 'web'],
] as const)('%s as %s is refused with a sentence', (input, kind) => {
  expect(typeof parseTarget(input, kind)).toBe('string')
})

test('a saved target reads back as itself', () => {
  for (const t of [
    { target: '10.0.0.5:8443', scheme: 'http' },
    { target: '10.0.0.5:8443', scheme: 'https' },
    { target: 'nas:80', scheme: 'http' },
    { target: 'nas:443', scheme: 'https' },
  ])
    expect(parseTarget(showTarget(t), 'web')).toEqual(t)
  expect(showTarget({ target: 'db:5432', scheme: 'http', type: 'tcp' })).toBe('db:5432')
  expect(showTarget({ target: 'dc:443', scheme: 'http', type: 'udp' })).toBe('dc:443')
})

test('loopback and free names', () => {
  expect(['localhost:80', '127.0.0.1:3000', '[::1]:80'].every(isLoopback)).toBe(true)
  expect(isLoopback('10.127.0.1:80')).toBe(false)
  expect(freeName('connector', [])).toBe('connector')
  expect(freeName('connector', ['connector', 'connector-2'])).toBe('connector-3')
})
