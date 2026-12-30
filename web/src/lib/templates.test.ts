import { expect, test } from 'vitest'
import type { Organization } from '@/api/types.gen'
import { appliesTo, describeTemplate, draftOf, namesOwnThings, templateBody, templateProblem } from '@/lib/templates'

const fresh = draftOf(null)

test('a ready-made template has a name until another is typed', () => {
  expect(templateBody({ ...fresh, all: true })).toMatchObject({ name: 'no-guests-or-pins', label: 'No guests or PINs', kind: 'no_guests', text: '', all_orgs: true, orgs: [] })
  expect(templateBody({ ...fresh, label: 'Accounts only' })).toMatchObject({ name: 'accounts-only', label: 'Accounts only' })
  expect(templateProblem({ ...fresh, kind: 'cedar', all: true }, [])).toMatch(/name/)
})

test('only what belongs to the kind is sent', () => {
  const d = { ...fresh, addresses: '203.0.113.7, 198.51.100.0/24', orgs: ['acme'] }
  expect(templateBody(d)).toMatchObject({ allow_ips: [], text: '' })
  expect(templateBody({ ...d, kind: 'addresses' })).toMatchObject({ allow_ips: ['203.0.113.7', '198.51.100.0/24'], text: '', orgs: ['acme'] })
  expect(templateBody({ ...d, kind: 'cedar', label: 'x' }).text).toContain('forbid')
})

test('a template keeps its name when its label changes', () => {
  const t = { name: 'office', label: 'Office', kind: 'addresses', text: 'forbid', allow_ips: ['203.0.113.7/32'], all_orgs: true }
  const d = draftOf(t)
  expect(d.addresses).toBe('203.0.113.7')
  expect(templateBody({ ...d, label: 'Head office' }, t.name)).toMatchObject({ name: 'office', label: 'Head office' })
})

test('what is missing is said', () => {
  expect(templateProblem(fresh, [])).toMatch(/at least one organization/)
  expect(templateProblem({ ...fresh, all: true }, ['no-guests-or-pins'])).toMatch(/already/)
  expect(templateProblem({ ...fresh, all: true, kind: 'addresses' }, [])).toMatch(/address/)
  expect(templateProblem({ ...fresh, orgs: ['acme'] }, [])).toBe('')
})

test('rules that name something of one organization are noticed', () => {
  expect(namesOwnThings('forbid (principal, action, resource == Resource::"wiki");')).toBe(true)
  expect(namesOwnThings('forbid (principal in Group::"x", action, resource);')).toBe(true)
  expect(namesOwnThings('forbid (principal, action, resource) when { resource.hostname like "a*" };')).toBe(true)
  expect(namesOwnThings('// not Resource::"wiki"\nforbid (principal, action == Action::"access", resource) when { context.method == "PUT" };')).toBe(false)
})

test('a template is described in words', () => {
  const orgs = ['a', 'b', 'c', 'd', 'e'].map((slug) => ({ id: slug, slug, name: slug.toUpperCase(), created_at: '' })) as Organization[]
  const t = { name: 't', kind: 'addresses', text: '', allow_ips: ['203.0.113.7/32'] }
  expect(describeTemplate(t)).toBe('Only from 203.0.113.7')
  expect(appliesTo({ ...t, all_orgs: true }, orgs)).toBe('All organizations')
  expect(appliesTo({ ...t, orgs: ['a', 'b'] }, orgs)).toBe('A, B')
  expect(appliesTo({ ...t, orgs: ['a', 'b', 'c', 'd', 'e'] }, orgs)).toBe('A, B, C and 2 more')
  expect(appliesTo(t, orgs)).toBe('No organization')
})
