import { expect, test } from 'vitest'
import type { Organization } from '@/api/types.gen'
import { appliesTo, describeForOrg, describeTemplate, draftOf, namesOwnThings, notAppliedAt, officeChanges, templateBody, templateProblem, triedAt } from '@/lib/templates'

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

test('office addresses are filled in per organization', () => {
  const acme = { id: 'a', slug: 'acme', name: 'Acme', created_at: '', office_ips: ['203.0.113.7/32'] }
  const globex = { id: 'g', slug: 'globex', name: 'Globex', created_at: '' }
  const d = { ...fresh, kind: 'addresses' as const, offices: true, addresses: '192.0.2.1', orgs: ['acme', 'globex'] }
  expect(templateProblem({ ...d, addresses: '' }, [])).toBe('')
  expect(templateBody(d)).toMatchObject({ allow_ips: ['192.0.2.1'], office_ips: true })
  expect(templateBody({ ...d, kind: 'no_guests' })).toMatchObject({ allow_ips: [], office_ips: false })
  expect(officeChanges(d, [acme, globex])).toEqual([])
  expect(officeChanges({ ...d, office: { acme: '203.0.113.7', globex: '198.51.100.0/24' } }, [acme, globex])).toEqual([{ slug: 'globex', office_ips: ['198.51.100.0/24'] }])
  expect(officeChanges({ ...d, office: { acme: '' } }, [acme])).toEqual([{ slug: 'acme', office_ips: [] }])
  expect(officeChanges({ ...d, offices: false, office: { acme: '' } }, [acme])).toEqual([])
  expect(triedAt(d, acme)).toMatchObject({ allow_ips: ['192.0.2.1', '203.0.113.7'], office_ips: false })
  expect(triedAt(d, globex)).toBeNull()
  expect(triedAt({ ...d, office: { globex: '198.51.100.9' } }, globex)).toMatchObject({ allow_ips: ['192.0.2.1', '198.51.100.9'] })
  const t = { name: 't', kind: 'addresses', text: '', office_ips: true, allow_ips: ['192.0.2.1/32'] }
  expect(notAppliedAt({ ...t, all_orgs: true }, [acme, globex])).toEqual(['Globex'])
  expect(notAppliedAt({ ...t, orgs: ['acme'] }, [acme, globex])).toEqual([])
  expect(notAppliedAt({ ...t, all_orgs: true, disabled: true }, [acme, globex])).toEqual([])
  expect(describeTemplate(t)).toBe('Only from 192.0.2.1, each organization’s own offices')
  expect(describeForOrg({ ...t, missing: true, allow_ips: undefined })).toMatch(/Not applied/)
  expect(describeForOrg(t)).toBe('Only from 192.0.2.1')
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
