import { useState } from 'react'
import { Plus, Send, Trash2 } from 'lucide-react'
import type { Channel, ChannelTest } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Ago, Confirm, EmptyState, Field, FormPanel, Loadable, PageHeader, SecretPanel, SelectField, Sub, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, can, enc, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'
import { ALERT_KINDS } from '@/pages/alerts'

const TYPES: Record<string, string> = { teams: 'Microsoft Teams', slack: 'Slack', webhook: 'Webhook', email: 'Email' }

export function NotificationsPage({ scope }: { scope: Scope }) {
  const { me } = useSession()
  const path = `${scope.base}/channels`
  const channels = useGet<Channel[]>(path)
  const [adding, setAdding] = useState(false)
  const [secret, setSecret] = useState<Channel | null>(null)
  const del = useChange((id: string) => api('DELETE', `${path}/${enc(id)}`), [path])
  const [tests, setTests] = useState<Record<string, ChannelTest | 'busy'>>({})
  const admin = can(me, 'admin')
  const provider = scope.kind === 'provider'
  const test = async (id: string) => {
    setTests((t) => ({ ...t, [id]: 'busy' }))
    try {
      const r = await api<ChannelTest>('POST', `${path}/${enc(id)}/test`)
      setTests((t) => ({ ...t, [id]: r }))
    } catch (e) {
      setTests((t) => ({ ...t, [id]: { ok: false, error: e instanceof Error ? e.message : String(e) } }))
    }
    void channels.refetch()
  }
  return (
    <>
      <PageHeader
        title="Notifications"
        description={
          provider
            ? 'Channels here get the alerts of every organization and of the edges.'
            : 'Channels here get this organization’s alerts. Your provider may get them too.'
        }
      >
        {admin && !adding && (
          <Button variant="outline" onClick={() => setAdding(true)}>
            <Plus />
            Add channel
          </Button>
        )}
      </PageHeader>
      {adding && (
        <AddChannel
          path={path}
          provider={provider}
          onClose={() => setAdding(false)}
          onAdded={(c) => {
            setAdding(false)
            if (c.secret) setSecret(c)
          }}
        />
      )}
      {secret && (
        <SecretPanel
          title={`Signing secret for ${secret.name}`}
          description="Each request carries X-St-Timestamp and X-St-Signature: sha256= and the HMAC-SHA256, with this secret, of the timestamp, a dot and the body. It is not shown again."
          lines={[secret.secret!]}
          onDone={() => setSecret(null)}
        />
      )}
      <Loadable query={channels} cols={5}>
        {(list) =>
          !list?.length ? (
            <EmptyState title="No channels yet">Add Microsoft Teams, Slack, a webhook or email to hear about alerts when they open and when they resolve.</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Channel</TableHead>
                  <TableHead>Sends to</TableHead>
                  <TableHead>Alerts</TableHead>
                  <TableHead>Last result</TableHead>
                  {admin && (
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((c) => {
                  const t = tests[c.id]
                  const failed = c.last_error_at && (!c.last_ok || c.last_error_at > c.last_ok)
                  return (
                    <TableRow key={c.id}>
                      <TableCell className="font-medium">
                        {c.name}
                        <Sub>{TYPES[c.type] ?? c.type}</Sub>
                      </TableCell>
                      <TableCell className="max-w-64 break-all whitespace-normal">{c.hint}</TableCell>
                      <TableCell className="max-w-64 whitespace-normal">{c.kinds?.length ? ALERT_KINDS.filter(([k]) => c.kinds!.includes(k)).map(([, l]) => l).join(', ') : 'All'}</TableCell>
                      <TableCell className="max-w-72">
                        {failed ? (
                          <>
                            <span className="text-destructive">Failed</span> <Ago t={c.last_error_at} />
                            <Sub className="truncate" title={c.last_error}>
                              {c.last_error}
                            </Sub>
                          </>
                        ) : c.last_ok ? (
                          <>
                            Sent <Ago t={c.last_ok} />
                          </>
                        ) : (
                          <span className="text-muted-foreground">Nothing sent yet</span>
                        )}
                        {t && t !== 'busy' && (
                          <span role="status" className={'block text-xs ' + (t.ok ? 'text-muted-foreground' : 'text-destructive')}>
                            {t.ok ? 'Test sent' : 'Test failed: ' + t.error}
                          </span>
                        )}
                      </TableCell>
                      {admin && (
                        <TableCell className="text-right whitespace-nowrap">
                          <Button variant="ghost" size="sm" disabled={t === 'busy'} onClick={() => void test(c.id)} aria-label={`Send a test to ${c.name}`}>
                            <Send />
                            Send test
                          </Button>
                          <Confirm title={`Delete ${c.name}?`} description="Alerts stop going there." confirm="Delete channel" onConfirm={() => del.mutateAsync(c.id)}>
                            <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" aria-label={`Delete ${c.name}`}>
                              <Trash2 />
                              Delete
                            </Button>
                          </Confirm>
                        </TableCell>
                      )}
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

function AddChannel({ path, provider, onClose, onAdded }: { path: string; provider: boolean; onClose: () => void; onAdded: (c: Channel) => void }) {
  const { settings } = useSession()
  const [v, setV] = useState({ name: '', type: 'teams', target: '' })
  const [kinds, setKinds] = useState<string[]>(ALERT_KINDS.map(([k]) => k))
  const add = useChange((c: Channel) => api<Channel>('POST', path, c), [path])
  const types = Object.entries(TYPES).filter(([t]) => t !== 'email' || settings.email)
  const email = v.type === 'email'
  const help: Record<string, string> = {
    teams: 'In Teams, add the Workflows template “Post to a channel when a webhook request is received” and paste its URL.',
    slack: 'A Slack incoming webhook URL, https://hooks.slack.com/services/…',
    webhook: 'JSON is POSTed here, signed with a secret shown once.',
    email: 'Up to ten addresses, separated by commas.',
  }
  return (
    <FormPanel
      title="Add a channel"
      submit="Add channel"
      pending={add.isPending}
      error={add.error}
      onCancel={onClose}
      onSubmit={() =>
        add.mutate({ name: v.name, type: v.type, target: v.target, kinds: kinds.length === ALERT_KINDS.length ? [] : kinds } as Channel, {
          onSuccess: (c) => onAdded(c),
        })
      }
    >
      <TextField id="ch-name" label="Name" required maxLength={100} placeholder={provider ? 'NOC' : 'IT team'} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} autoFocus />
      <SelectField id="ch-type" label="Type" value={v.type} onChange={(type) => setV({ ...v, type })} options={types} />
      <TextField
        id="ch-target"
        label={email ? 'Email addresses' : 'Webhook URL'}
        type={email ? 'text' : 'url'}
        required
        className="col-span-full"
        placeholder={email ? 'noc@example.com, oncall@example.com' : 'https://…'}
        help={help[v.type] + (!provider && !email ? ' It must be a public https address.' : '')}
        value={v.target}
        onChange={(e) => setV({ ...v, target: e.target.value })}
      />
      <Field id="ch-kinds" label="Alerts" className="col-span-full">
        <div id="ch-kinds" role="group" aria-label="Alerts" className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,15rem),1fr))] gap-2">
          {ALERT_KINDS.map(([k, label]) => (
            <div key={k} className="flex items-center gap-2">
              <Checkbox
                id={`ch-kind-${k}`}
                checked={kinds.includes(k)}
                onCheckedChange={(c) => setKinds(c === true ? [...kinds, k] : kinds.filter((x) => x !== k))}
              />
              <Label htmlFor={`ch-kind-${k}`} className="font-normal">
                {label}
              </Label>
            </div>
          ))}
        </div>
      </Field>
    </FormPanel>
  )
}
