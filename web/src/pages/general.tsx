import { useState } from 'react'
import type { Checklist, Instance, UpdateInstance } from '@/api/types.gen'
import { ActionError, FormPanel, PageHeader, SelectField, TextField } from '@/components/common'
import { ResetServer } from '@/components/reset-server'
import { Button } from '@/components/ui/button'
import { api, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'
import { ACCOUNT_TYPES } from '@/lib/setup'

export function GeneralPage() {
  const { settings, setSettings } = useSession()
  const [type, setType] = useState(settings.instance.type)
  const [name, setName] = useState(settings.instance.name ?? '')
  const checklist = useGet<Checklist>('/checklist')
  const save = useChange((b: UpdateInstance) => api<Instance>('PATCH', '/instance', b), ['/checklist'])
  const hidden = checklist.data?.dismissed
  return (
    <>
      <PageHeader title="General" description="Who uses this server. It changes what the console shows, never who may do what." />
      <FormPanel
        submit="Save"
        pending={save.isPending}
        error={save.error}
        onSubmit={() => save.mutate({ type, name }, { onSuccess: (instance) => setSettings({ ...settings, instance }) })}
      >
        <SelectField id="instance-type" label="Used for" value={type} onChange={setType} options={ACCOUNT_TYPES.map((t) => [t.id, t.title])} />
        <TextField id="instance-name" label="Name" maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
      </FormPanel>
      <p className="text-sm text-muted-foreground">To add more organizations, choose “My customers”.</p>
      {settings.instance.org && checklist.data && (
        <section className="mt-10">
          <h3 className="font-semibold">Getting started</h3>
          <p className="mt-1 text-sm text-muted-foreground">{hidden ? 'The checklist with first steps is hidden.' : 'The checklist with first steps shows on the first page.'}</p>
          <ActionError error={save.error} />
          <Button variant="outline" className="mt-4" disabled={save.isPending} onClick={() => save.mutate({ checklist: hidden })}>
            {hidden ? 'Show the checklist' : 'Hide the checklist'}
          </Button>
        </section>
      )}
      <ResetServer />
    </>
  )
}
