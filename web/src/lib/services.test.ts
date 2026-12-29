import { expect, test } from 'vitest'
import type { Resource } from '@/api/types.gen'
import { ANY, joinHost, labelOf, labels, splitHost } from '@/lib/services'

const r = (name: string, label?: string, hostname?: string): Resource => ({ name, label, hostname, type: 'http', site: 'home', target: 'a:80', listen_port: hostname ? 0 : 5000 })

test('a service goes by its label, or else its name', () => {
  expect(labelOf(r('wiki', 'Company Wiki'))).toBe('Company Wiki')
  expect(labelOf(r('wiki'))).toBe('wiki')
  expect(labels([r('wiki', 'Wiki', 'wiki.a.test'), r('wiki-2', 'Wiki'), r('nas', 'NAS')])).toEqual({ wiki: 'Wiki (wiki.a.test)', 'wiki-2': 'Wiki (:5000)', nas: 'NAS' })
  expect(labels(null)).toEqual({})
})

test('an address splits at the longest domain and joins back', () => {
  const domains = ['acme.test', 'example.com', 'eu.example.com']
  expect(splitHost('wiki.acme.test', domains)).toEqual({ sub: 'wiki', domain: 'acme.test' })
  expect(splitHost('a.b.eu.example.com', domains)).toEqual({ sub: 'a.b', domain: 'eu.example.com' })
  expect(splitHost('example.com', domains)).toEqual({ sub: '', domain: 'example.com' })
  expect(splitHost('notexample.com', domains)).toBeUndefined()
  for (const h of ['wiki.acme.test', 'a.b.eu.example.com', 'example.com']) expect(joinHost(splitHost(h, domains)!)).toBe(h)
  expect(joinHost({ sub: 'x.example.org', domain: ANY })).toBe('x.example.org')
})
