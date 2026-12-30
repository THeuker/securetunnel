import type { Organization, PolicyTemplate } from '@/api/types.gen'
import { showAddress } from '@/lib/access'
import { list } from '@/lib/api'
import { shortName } from '@/lib/names'

export type TemplateKind = 'no_guests' | 'addresses' | 'cedar'

export const TEMPLATE_KINDS: { id: TemplateKind; title: string; text: string }[] = [
  { id: 'no_guests', title: 'No guests or PINs', text: 'Only people with an account get in. Guest codes and PINs stop working.' },
  { id: 'addresses', title: 'Only from certain addresses', text: 'From anywhere else, nobody gets in. That includes service tokens.' },
  { id: 'cedar', title: 'Your own rule', text: 'Written in Cedar, for anything else.' },
]

// Draft is a template as the form holds it.
export interface Draft {
  kind: TemplateKind
  label: string // '' for the ready-made name
  description: string
  addresses: string
  text: string
  off: boolean
  all: boolean
  orgs: string[]
}

const EXAMPLE = '// Contractors may read, not write.\nforbid (principal in Group::"contractors", action, resource)\nwhen { context.method != "GET" && context.method != "HEAD" };'

export function draftOf(t: PolicyTemplate | null): Draft {
  if (!t) return { kind: 'no_guests', label: '', description: '', addresses: '', text: EXAMPLE, off: false, all: false, orgs: [] }
  return {
    kind: t.kind as TemplateKind,
    label: labelOfTemplate(t),
    description: t.description ?? '',
    addresses: (t.allow_ips ?? []).map(showAddress).join(', '),
    text: t.text,
    off: t.disabled ?? false,
    all: t.all_orgs ?? false,
    orgs: t.orgs ?? [],
  }
}

export const labelOfTemplate = (t: PolicyTemplate) => t.label || t.name

// draftLabel is what a template will be called: a ready-made one has a name
// until another is typed.
export const draftLabel = (d: Draft) => d.label.trim() || (d.kind === 'cedar' ? '' : TEMPLATE_KINDS.find((k) => k.id === d.kind)!.title)

// templateBody is what to save, under the name it has or gets.
export function templateBody(d: Draft, name = shortName(draftLabel(d))): PolicyTemplate {
  return {
    name,
    label: draftLabel(d),
    description: d.description.trim(),
    kind: d.kind,
    text: d.kind === 'cedar' ? d.text : '',
    allow_ips: d.kind === 'addresses' ? list(d.addresses) : [],
    disabled: d.off,
    all_orgs: d.all,
    orgs: d.all ? [] : d.orgs,
  }
}

// templateProblem says what is missing. taken are the names in use.
export function templateProblem(d: Draft, taken: string[]): string {
  const name = shortName(draftLabel(d))
  if (!name) return 'Give the template a name with letters or digits.'
  if (taken.includes(name)) return 'There is a template with this name already. Edit that one, or choose another name.'
  if (d.kind === 'addresses' && !list(d.addresses).length) return 'Add at least one address.'
  if (!d.all && !d.orgs.length) return 'Choose at least one organization, or all of them.'
  return ''
}

// namesOwnThings reports whether a rule names something that differs per
// organization, such as a service or a group. Elsewhere it does nothing.
export function namesOwnThings(cedar: string): boolean {
  const code = cedar.replace(/\/\/.*$/gm, '')
  return /\b(Resource|Site|Group|User|ServiceToken)::"/.test(code) || /\bresource\.(name|hostname|site)\b/.test(code)
}

export function describeTemplate(t: PolicyTemplate): string {
  if (t.kind === 'addresses') return 'Only from ' + (t.allow_ips ?? []).map(showAddress).join(', ')
  return TEMPLATE_KINDS.find((k) => k.id === t.kind)?.title ?? t.kind
}

export function appliesTo(t: PolicyTemplate, orgs: Organization[]): string {
  if (t.all_orgs) return 'All organizations'
  const names = (t.orgs ?? []).map((s) => orgs.find((o) => o.slug === s)?.name || s)
  if (!names.length) return 'No organization'
  return names.length > 4 ? `${names.slice(0, 3).join(', ')} and ${names.length - 3} more` : names.join(', ')
}
