import { Fragment, useState } from 'react'
import { Loader2, Plus } from 'lucide-react'
import type { Organization, PolicyTemplate, Resource } from '@/api/types.gen'
import type { Scope } from '@/App'
import { CedarEditor } from '@/components/cedar-editor'
import { Choices } from '@/components/choice'
import { ActionError, Confirm, EmptyState, Field, Loadable, PageHeader, SelectField, Sub, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, list, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'
import { appliesTo, describeTemplate, type Draft, draftLabel, draftOf, labelOfTemplate, namesOwnThings, notAppliedAt, officeChanges, officeOf, some, TEMPLATE_KINDS, templateBody, templateProblem, triedAt, usesOffices } from '@/lib/templates'
import { DryRun } from '@/pages/policies'

const PATH = '/policy-templates'

// PolicyTemplatesPage holds the rules that the provider writes once, for
// all organizations or some of them.
export function PolicyTemplatesPage({ scope: _ }: { scope: Scope }) {
  const { me } = useSession()
  const templates = useGet<PolicyTemplate[]>(PATH)
  const orgs = useGet<Organization[]>('/orgs')
  const [open, setOpen] = useState<PolicyTemplate | 'new' | null>(null)
  const edit = can(me, 'admin')
  return (
    <>
      <PageHeader title="Policy templates" description="Rules you write once, for all organizations or some of them. A template can only keep people out, never let them in.">
        {edit && !open && (
          <Button variant="outline" onClick={() => setOpen('new')}>
            <Plus />
            New template
          </Button>
        )}
      </PageHeader>
      <Loadable query={templates} cols={4}>
        {(ts) =>
          open ? (
            <Editor template={open === 'new' ? null : open} taken={open === 'new' ? (ts ?? []).map((t) => t.name) : []} orgs={orgs.data ?? []} onClose={() => setOpen(null)} />
          ) : !ts?.length ? (
            <EmptyState title="No templates yet">Start with a ready-made one, such as keeping guests and PINs out, and choose which organizations it is for.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Template</TableHead>
                  <TableHead>Rule</TableHead>
                  <TableHead>Applies to</TableHead>
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {ts.map((t) => {
                  const without = notAppliedAt(t, orgs.data ?? [])
                  return (
                    <TableRow key={t.name}>
                      <TableCell className="max-w-72 whitespace-normal">
                        <span className="font-medium">{labelOfTemplate(t)}</span>
                        {t.description && <Sub>{t.description}</Sub>}
                      </TableCell>
                      <TableCell className="max-w-72 break-words whitespace-normal">
                        {describeTemplate(t)}
                        {t.error && <Sub className="text-destructive">{t.disabled ? 'No longer valid' : 'No longer valid: services with sign-in refuse everyone. Fix it or turn it off.'}</Sub>}
                      </TableCell>
                      <TableCell className="max-w-64 whitespace-normal">
                        {appliesTo(t, orgs.data ?? [])}
                        {t.disabled && <Sub>Off, so not applied now</Sub>}
                        {without.length > 0 && <Sub className="text-warning">Not applied at {some(without)}: no office addresses</Sub>}
                      </TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        <Button variant="ghost" size="sm" onClick={() => setOpen(t)} aria-label={`${edit ? 'Edit' : 'View'} ${labelOfTemplate(t)}`}>
                          {edit ? 'Edit' : 'View'}
                        </Button>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )
        }
      </Loadable>
    </>
  )
}

function Editor({ template, taken, orgs, onClose }: { template: PolicyTemplate | null; taken: string[]; orgs: Organization[]; onClose: () => void }) {
  const { me } = useSession()
  const edit = can(me, 'admin')
  const [d, setD] = useState(() => draftOf(template))
  const [problem, setProblem] = useState('')
  const chosen = d.all ? orgs : orgs.filter((o) => d.orgs.includes(o.slug))
  const offices = usesOffices(d)
  const without = offices ? chosen.filter((o) => !list(officeOf(d, o)).length).map((o) => o.name || o.slug) : []
  // Organizations hold the templates that apply to them, so those are read again too.
  // The addresses go first, so the template never applies without them.
  const save = useChange(async (t: PolicyTemplate) => {
    for (const { slug, office_ips } of officeChanges(d, chosen)) await api('PUT', `/orgs/${enc(slug)}/office-ips`, { office_ips })
    return api('PUT', `${PATH}/${enc(t.name)}`, t)
  }, [PATH, '/orgs'])
  const remove = useChange((name: string) => api('DELETE', `${PATH}/${enc(name)}`), [PATH, '/orgs'])
  const set = (part: Partial<Draft>) => {
    setProblem('')
    setD({ ...d, ...part })
  }
  const addMine = me.address && !list(d.addresses).includes(me.address)
  const body = templateBody(d, template?.name)
  return (
    <div className="max-w-3xl space-y-10">
      <form
        aria-label={template ? labelOfTemplate(template) : 'New template'}
        className="rounded-lg bg-muted p-5"
        onSubmit={(e) => {
          e.preventDefault()
          const wrong = templateProblem(d, taken)
          setProblem(wrong)
          if (!wrong) save.mutate(body, { onSuccess: onClose })
        }}
      >
        <h3 className="mb-4 font-semibold">{template ? labelOfTemplate(template) : 'New template'}</h3>
        <fieldset disabled={!edit} className="grid min-w-0 gap-5">
          <Choices name="template-kind" legend="What it does" options={TEMPLATE_KINDS} value={d.kind} onChange={(kind) => set({ kind })} />
          {d.kind === 'addresses' && (
            <div className="grid justify-items-start gap-2">
              <TextField
                id="template-addresses"
                className="w-full"
                label={offices ? 'IP addresses (optional)' : 'IP addresses'}
                required={!offices}
                placeholder="203.0.113.7, 198.51.100.0/24"
                help="Public addresses, or ranges such as 198.51.100.0/24. The same ones hold for every organization you choose."
                value={d.addresses}
                onChange={(e) => set({ addresses: e.target.value })}
              />
              {edit && addMine && (
                <Button type="button" variant="outline" size="sm" onClick={() => set({ addresses: [...list(d.addresses), me.address].join(', ') })}>
                  <Plus />
                  Add mine: {me.address}
                </Button>
              )}
              <label className="mt-1 flex cursor-pointer items-center gap-2 text-sm">
                <Checkbox checked={d.offices} onCheckedChange={(c) => set({ offices: c === true })} />
                Also each organization’s own office addresses
              </label>
            </div>
          )}
          {d.kind === 'cedar' && (
            <Field id="template-text" label="Cedar" help="Only forbid statements.">
              <CedarEditor id="template-text" label="Cedar policy" value={d.text} onChange={(text) => set({ text })} readOnly={!edit} />
              {namesOwnThings(d.text) && (
                <p role="status" className="text-sm text-warning">
                  This rule names a service, site, group, user or token. It does nothing for an organization that has none with exactly that name.
                </p>
              )}
            </Field>
          )}
          <TextField id="template-label" label="Name" maxLength={200} required={d.kind === 'cedar'} placeholder={draftLabel({ ...d, label: '' }) || 'Read only'} value={d.label} onChange={(e) => set({ label: e.target.value })} />
          <TextField
            id="template-description"
            label="Description (optional)"
            maxLength={500}
            help="Organizations see the name and this text on their Access page."
            value={d.description}
            onChange={(e) => set({ description: e.target.value })}
          />
          <fieldset className="grid gap-2">
            <legend className="mb-2 text-sm font-medium">Applies to</legend>
            {[true, false].map((all) => (
              <label key={String(all)} className="flex cursor-pointer items-center gap-2 text-sm">
                <input
                  type="radio"
                  name="template-orgs"
                  checked={d.all === all}
                  onChange={() => set({ all })}
                  className="size-4 accent-primary focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                />
                {all ? 'All organizations, also new ones' : 'Only these organizations'}
              </label>
            ))}
            {(!d.all || offices) && (
              <div className="mt-1 grid max-h-96 gap-3 overflow-y-auto rounded-md border bg-card p-3">
                {orgs.map((o) => (
                  <Fragment key={o.slug}>
                    {d.all ? (
                      <p className="text-sm">{o.name || o.slug}</p>
                    ) : (
                      <label className="flex cursor-pointer items-center gap-2 text-sm">
                        <Checkbox checked={d.orgs.includes(o.slug)} onCheckedChange={(c) => set({ orgs: c === true ? [...d.orgs, o.slug] : d.orgs.filter((s) => s !== o.slug) })} />
                        {o.name || o.slug}
                      </label>
                    )}
                    {offices && chosen.includes(o) && (
                      <Input
                        className="-mt-1"
                        aria-label={`Office addresses of ${o.name || o.slug}`}
                        placeholder="Office addresses, such as 203.0.113.7"
                        autoComplete="off"
                        spellCheck={false}
                        value={officeOf(d, o)}
                        onChange={(e) => set({ office: { ...d.office, [o.slug]: e.target.value } })}
                      />
                    )}
                  </Fragment>
                ))}
                {!orgs.length && <p className="text-sm text-muted-foreground">There are no organizations yet.</p>}
              </div>
            )}
            {offices && <p className="text-xs text-muted-foreground">Office addresses belong to the organization: every template that uses them follows a change here.</p>}
          </fieldset>
          <label className="flex cursor-pointer items-center gap-2 text-sm">
            <Checkbox checked={d.off} onCheckedChange={(c) => set({ off: c === true })} />
            Off (kept, but not applied)
          </label>
        </fieldset>
        {edit && !d.off && chosen.length > 0 && (
          <p className="mt-5 text-sm">
            Applies to every service with sign-in at {chosen.length === 1 ? chosen[0].name || chosen[0].slug : `${chosen.length} organizations`}, within a second after you save. Public services are not covered.
          </p>
        )}
        {!d.off && without.length > 0 && (
          <p role="status" className="mt-2 text-sm text-warning">
            Not applied at {some(without)} until you fill in office addresses.
          </p>
        )}
        <div className="mt-4">
          <ActionError error={problem ? new Error(problem) : (save.error ?? remove.error)} />
        </div>
        <div className="mt-2 flex flex-wrap gap-2">
          {edit && (
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {template ? 'Save changes' : 'Save template'}
            </Button>
          )}
          <Button type="button" variant="ghost" onClick={onClose}>
            {edit ? 'Cancel' : 'Back'}
          </Button>
          {edit && template && (
            <Confirm
              title={`Delete ${labelOfTemplate(template)}?`}
              description="It stops applying within a second, at every organization."
              confirm="Delete template"
              onConfirm={() => remove.mutateAsync(template.name).then(onClose)}
            >
              <Button type="button" variant="ghost" className="text-destructive hover:text-destructive">
                Delete
              </Button>
            </Confirm>
          )}
        </div>
      </form>
      <TryTemplate orgs={chosen} at={(o) => triedAt(d, o, template?.name)} />
    </div>
  )
}

// TryTemplate decides a request at one of the organizations with the
// template as it is in the form.
function TryTemplate({ orgs, at }: { orgs: Organization[]; at: (o: Organization) => PolicyTemplate | null }) {
  const [picked, setPicked] = useState('')
  const org = orgs.find((o) => o.slug === picked) ?? orgs[0]
  const resources = useGet<Resource[]>(org ? `/orgs/${enc(org.slug)}/resources` : null)
  if (!org) return null
  const template = at(org)
  return (
    <div className="space-y-4">
      <SelectField id="try-org" label="Try it at" value={org.slug} onChange={setPicked} options={orgs.map((o) => [o.slug, o.name || o.slug])} />
      {!template && <p className="text-sm text-muted-foreground">It does not apply here yet: there are no office addresses.</p>}
      {template && resources.data && (
        <DryRun
          key={org.slug}
          scope={{ kind: 'org', org: org.slug, base: `/orgs/${enc(org.slug)}` }}
          resources={resources.data.filter((r) => r.type === 'http' && r.access !== 'public')}
          draft={null}
          template={template}
        />
      )}
    </div>
  )
}
