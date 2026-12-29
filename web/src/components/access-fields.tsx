import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Plus } from 'lucide-react'
import type { IdentityProvider, Organization, ServiceToken } from '@/api/types.gen'
import type { Scope } from '@/App'
import { TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { newPin, type Access } from '@/lib/access'
import { list, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'
import { cn } from '@/lib/utils'

const MODE_KEY = 'st-access-mode'

// useAccessMode remembers, per browser, whether someone works in Advanced.
export function useAccessMode(): [boolean, (advanced: boolean) => void] {
  const [advanced, setAdvanced] = useState(() => localStorage.getItem(MODE_KEY) === 'advanced')
  return [
    advanced,
    (a) => {
      localStorage.setItem(MODE_KEY, a ? 'advanced' : 'simple')
      setAdvanced(a)
    },
  ]
}

export function ModeToggle({ advanced, onChange }: { advanced: boolean; onChange: (advanced: boolean) => void }) {
  return (
    <div role="group" aria-label="Access settings" className="inline-flex gap-0.5 rounded-md bg-secondary p-0.5">
      {[false, true].map((a) => (
        <button
          key={String(a)}
          type="button"
          aria-pressed={a === advanced}
          onClick={() => onChange(a)}
          className={cn(
            'rounded-[calc(var(--radius-md)-2px)] px-3 py-1 text-sm font-medium focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none',
            a === advanced ? 'bg-card text-foreground shadow-xs' : 'text-secondary-foreground hover:text-foreground',
          )}
        >
          {a ? 'Advanced' : 'Simple'}
        </button>
      ))}
    </div>
  )
}

function Switch({ id, title, text, checked, onChange, children }: { id: string; title: string; text: string; checked: boolean; onChange: (c: boolean) => void; children?: ReactNode }) {
  return (
    <div className="py-4 first:pt-0 last:pb-0">
      <div className="flex items-start gap-3">
        <Checkbox id={id} checked={checked} onCheckedChange={(c) => onChange(c === true)} aria-describedby={id + '-text'} className="mt-0.5" />
        <div className="min-w-0 flex-1">
          <label htmlFor={id} className="block cursor-pointer text-sm font-medium">
            {title}
          </label>
          <p id={id + '-text'} className="text-sm text-muted-foreground">
            {text}
          </p>
          {checked && children && <div className="mt-3 grid gap-3">{children}</div>}
        </div>
      </div>
    </div>
  )
}

// PinField sets a PIN, or keeps, changes or removes the one there is. Only
// the server knows that one, and only as a hash.
function PinField({ value: v, set }: { value: Access; set: (part: Partial<Access>) => void }) {
  const [had] = useState(v.pinId)
  const [open, setOpen] = useState(false)
  if (v.pinId && !open)
    return (
      <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
        Anyone with the PIN also gets in.
        <Button type="button" variant="link" className="h-auto p-0" onClick={() => setOpen(true)}>
          Change the PIN
        </Button>
        <Button type="button" variant="link" className="h-auto p-0" onClick={() => set({ pin: '', pinId: '' })}>
          Remove it
        </Button>
      </p>
    )
  return (
    <div className="grid gap-2">
      <TextField
        id="access-pin"
        label={open ? 'New PIN' : 'PIN (optional)'}
        autoComplete="off"
        maxLength={80}
        help={
          'For people without an account. Whoever knows it gets into this service, and you cannot see who they are. At least 8 digits or letters. Note it down: it is not shown again.' +
          (had ? ' People who used the old PIN are signed out.' : '')
        }
        value={v.pin}
        onChange={(e) => set({ pin: e.target.value })}
      />
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" variant="outline" size="sm" onClick={() => set({ pin: newPin() })}>
          Generate PIN
        </Button>
        {had && (
          <Button
            type="button"
            variant="link"
            className="h-auto p-0"
            onClick={() => {
              setOpen(false)
              set({ pin: '', pinId: had })
            }}
          >
            Keep the old PIN
          </Button>
        )}
      </div>
    </div>
  )
}

// AccessFields asks who may open a service. Simple has two switches, for
// sign-in and for addresses; Advanced adds groups, service tokens and
// leaving it all to policies. Both edit the same settings, and Simple says
// so when a service uses more than it shows.
export function AccessFields({
  scope,
  value: v,
  onChange,
  advanced,
  signInFixed,
  noSignIn,
}: {
  scope: Scope
  value: Access
  onChange: (a: Access) => void
  advanced: boolean
  signInFixed?: boolean
  noSignIn?: boolean // UDP
}) {
  const { me, settings } = useSession()
  const org = scope.kind === 'org' ? scope.org : ''
  const idp = useGet<IdentityProvider | null>(`${scope.base}/identity-provider`, { orNull404: true })
  const orgs = useGet<Organization[]>('/orgs')
  const tokens = useGet<ServiceToken[]>(advanced ? `${scope.base}/service-tokens` : null)
  const own = orgs.data?.find((o) => o.slug === org)
  const nobody = idp.data === null && !!own && !own.staff_sign_in
  const set = (part: Partial<Access>) => onChange({ ...v, ...part })
  const tokenNames = (tokens.data ?? []).map((t) => t.name)
  const extras = [v.groups && !v.everyone && `groups ${v.groups}`, v.tokens && `service tokens ${v.tokens}`].filter(Boolean)
  const addMine = me.address && !list(v.addresses).includes(me.address)

  return (
    <div className="divide-y">
      {!noSignIn && (
        <Switch
          id="access-sign-in"
          title="Ask people to sign in"
          text={signInFixed ? 'Set when the service was published. To change it, edit the service.' : 'They use the account they already have. Nothing reaches your service before that.'}
          checked={v.signIn}
          onChange={(signIn) => !signInFixed && set({ signIn })}
        >
          {nobody && !v.guests && !v.pin && !v.pinId && (
            <p role="status" className="rounded-md border border-warning/40 px-3 py-2 text-sm text-warning">
              Nobody can sign in to this organization yet.{' '}
              <Link to={`${scope.base}/sign-in`} className="font-medium underline underline-offset-4">
                Set up sign-in
              </Link>
            </p>
          )}
          {v.policyOnly ? (
            !advanced && (
              <p className="text-sm">
                Your policies decide who gets in.{' '}
                <Button type="button" variant="link" className="h-auto p-0" onClick={() => set({ policyOnly: false })}>
                  Choose people here instead
                </Button>
              </p>
            )
          ) : (
            <>
              <fieldset className="grid gap-2">
                <legend className="sr-only">Who may open it</legend>
                {[true, false].map((everyone) => (
                  <label key={String(everyone)} className="flex cursor-pointer items-center gap-2 text-sm">
                    <input
                      type="radio"
                      name="access-who"
                      checked={v.everyone === everyone}
                      onChange={() => set({ everyone })}
                      className="size-4 accent-primary focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                    />
                    {everyone ? `Everyone in ${own?.name || org}` : 'Only these people'}
                  </label>
                ))}
              </fieldset>
              {!v.everyone && (
                <TextField
                  id="access-people"
                  label="People"
                  placeholder="ana@example.com, example.com"
                  help="Email addresses, or a domain for everyone at a company."
                  required={!v.groups.trim()}
                  value={v.people}
                  onChange={(e) => set({ people: e.target.value })}
                />
              )}
              {advanced && !v.everyone && (
                <TextField id="access-groups" label="Groups" placeholder="engineering, Domain Admins" help="As your identity provider names them, with commas between." value={v.groups} onChange={(e) => set({ groups: e.target.value })} />
              )}
              <PinField value={v} set={set} />
              {settings.email || v.guests ? (
                <TextField
                  id="access-guests"
                  label="Guests (optional)"
                  placeholder="ada@supplier.com"
                  help="People without an account at your organization. They sign in with a code sent to their email address."
                  value={v.guests}
                  onChange={(e) => set({ guests: e.target.value })}
                />
              ) : (
                advanced && <p className="text-sm text-muted-foreground">To let in guests with a code by email, set up a mail server on this SecureTunnel server first.</p>
              )}
              {advanced && (
                <TextField
                  id="access-tokens"
                  label="Service tokens"
                  placeholder={tokenNames[0] ?? 'uptime-monitor'}
                  help={tokenNames.length ? `For scripts and machines, next to the people. Yours: ${tokenNames.join(', ')}.` : 'For scripts and machines, next to the people. You have none yet.'}
                  value={v.tokens}
                  onChange={(e) => set({ tokens: e.target.value })}
                />
              )}
              {!advanced && extras.length > 0 && <p className="text-sm text-muted-foreground">Also lets in {extras.join(' and ')}. Change that in Advanced.</p>}
            </>
          )}
          {advanced && (
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <Checkbox checked={v.policyOnly} onCheckedChange={(c) => set({ policyOnly: c === true })} />
              Only policies decide
            </label>
          )}
        </Switch>
      )}
      <Switch id="access-limit" title="Only allow certain addresses" text="Such as your office. From anywhere else, nobody gets in." checked={v.limit} onChange={(limit) => set({ limit })}>
        <TextField
          id="access-addresses"
          label="IP addresses"
          required
          placeholder="203.0.113.7, 198.51.100.0/24"
          help="Public addresses, or ranges such as 198.51.100.0/24."
          value={v.addresses}
          onChange={(e) => set({ addresses: e.target.value })}
        />
        {addMine && (
          <Button type="button" variant="outline" size="sm" className="justify-self-start" onClick={() => set({ addresses: [...list(v.addresses), me.address].join(', ') })}>
            <Plus />
            Add mine: {me.address}
          </Button>
        )}
      </Switch>
      {!v.signIn && !v.limit && (
        <p role="status" className="pt-4 text-sm font-medium text-destructive">
          {noSignIn ? 'Anyone on the internet can send to this. Make sure the service itself checks who they are.' : 'Anyone on the internet can open this.'}
        </p>
      )}
    </div>
  )
}
