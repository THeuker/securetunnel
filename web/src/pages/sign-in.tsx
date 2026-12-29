import { useState } from 'react'
import type { IdentityProvider } from '@/api/types.gen'
import type { Scope } from '@/App'
import { Confirm, CopyButton, EmptyState, FormPanel, Loadable, Mono, PageHeader, TextField, When } from '@/components/common'
import { MFASection } from '@/components/mfa'
import { Button } from '@/components/ui/button'
import { api, can, isStaff, list, useChange, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'

export function OrgSignInPage({ scope }: { scope: Scope }) {
  const { settings } = useSession()
  return (
    <IdentityProviderPage
      path={`${scope.base}/identity-provider`}
      title="Sign-in"
      description="The identity provider this organization’s users and admins sign in with."
      missing="Resources with single sign-on, and this organization’s admins, need one."
      uris={[
        ['Resources', settings.redirect_uri],
        ['Console', settings.console_redirect_uri],
      ]}
    />
  )
}

export function ProviderSignInPage() {
  const { settings } = useSession()
  return (
    <IdentityProviderPage
      path="/provider/identity-provider"
      title="Staff sign-in"
      description="The provider’s own identity provider. Staff sign in to the console with it; customers never can."
      missing="Staff cannot sign in to the console until one is set up."
      uris={[['Console', settings.console_redirect_uri]]}
    />
  )
}

function IdentityProviderPage({ path, title, description, missing, uris }: { path: string; title: string; description: string; missing: string; uris: [string, string | undefined][] }) {
  const { me } = useSession()
  const idp = useGet<IdentityProvider | null>(path, { orNull404: true })
  const [editing, setEditing] = useState(false)
  const remove = useChange(() => api('DELETE', path), [path])
  // Staff may let an organization, such as their own, use staff sign-in.
  const staffPath = path.startsWith('/orgs/') && isStaff(me) && can(me, 'admin') ? path.replace(/identity-provider$/, 'staff-sign-in') : null
  const useStaff = useChange((enabled: boolean) => api('PUT', staffPath!, { enabled }), [path])
  const edit = can(me, 'admin')
  const register = (
    <section className="mt-10">
      <h3 className="font-semibold">Redirect URIs to register</h3>
      <p className="mt-1 text-sm text-muted-foreground">Add these to the OIDC web application at your identity provider.</p>
      <dl className="mt-4 grid grid-cols-[max-content_minmax(0,1fr)] items-center gap-x-6 gap-y-3 text-sm">
        {uris
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="font-medium text-muted-foreground">{k}</dt>
              <dd className="flex flex-wrap items-center gap-2">
                <Mono>{v}</Mono>
                <CopyButton text={v!} />
              </dd>
            </div>
          ))}
      </dl>
    </section>
  )
  return (
    <>
      <PageHeader title={title} description={description} />
      <Loadable query={idp} cols={2}>
        {(p) => (
          <>
            {editing && <EditIdentityProvider path={path} current={p?.staff ? null : p} onClose={() => setEditing(false)} />}
            {!p ? (
              !editing && (
                <EmptyState title="No identity provider yet" action={
                    edit && (
                      <div className="flex flex-wrap justify-center gap-2">
                        <Button onClick={() => setEditing(true)}>Set up</Button>
                        {staffPath && (
                          <Confirm
                            title="Use staff sign-in here?"
                            description="Everyone who can sign in with the provider’s own identity provider can then sign in to this organization. Do this only for your own organization, never for a customer."
                            confirm="Use staff sign-in"
                            onConfirm={() => useStaff.mutateAsync(true)}
                          >
                            <Button variant="outline">Use staff sign-in</Button>
                          </Confirm>
                        )}
                      </div>
                    )
                  }>
                  {missing}
                </EmptyState>
              )
            ) : p.staff ? (
              !editing && (
                <section className="rounded-lg border p-5">
                  <h3 className="font-semibold">This organization uses staff sign-in</h3>
                  <p className="mt-1 text-sm text-muted-foreground">
                    People sign in with the provider’s own identity provider, <Mono className="break-all">{p.issuer}</Mono>. An identity provider set up here takes over.
                  </p>
                  {edit && (
                    <div className="mt-4 flex flex-wrap gap-2">
                      <Button variant="outline" onClick={() => setEditing(true)}>
                        Set up its own
                      </Button>
                      {staffPath && (
                        <Confirm
                          title="Stop using staff sign-in?"
                          description="Nobody can sign in to this organization any more until it has its own identity provider. Signed-in sessions stay until they expire."
                          confirm="Stop using it"
                          onConfirm={() => useStaff.mutateAsync(false)}
                        >
                          <Button variant="ghost" className="text-destructive hover:text-destructive">
                            Stop using it
                          </Button>
                        </Confirm>
                      )}
                    </div>
                  )}
                </section>
              )
            ) : (
              <section>
                <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
                  <dt className="font-medium text-muted-foreground">Issuer</dt>
                  <dd>
                    <Mono>{p.issuer}</Mono>
                  </dd>
                  <dt className="font-medium text-muted-foreground">Client ID</dt>
                  <dd>
                    <Mono>{p.client_id}</Mono>
                  </dd>
                  <dt className="font-medium text-muted-foreground">Client secret</dt>
                  <dd>{p.client_secret_set ? 'Stored, never shown' : 'None (public client)'}</dd>
                  <dt className="font-medium text-muted-foreground">Secret expires</dt>
                  <dd>{p.secret_expires || <span className="text-muted-foreground">Not entered</span>}</dd>
                  <dt className="font-medium text-muted-foreground">Extra scopes</dt>
                  <dd>{p.scopes?.length ? p.scopes.join(', ') : 'None'}</dd>
                  <dt className="font-medium text-muted-foreground">Groups claim</dt>
                  <dd>{p.groups_claim || 'groups'}</dd>
                  <dt className="font-medium text-muted-foreground">Added</dt>
                  <dd>
                    <When t={p.created_at} />
                  </dd>
                </dl>
                {edit && !editing && (
                  <div className="mt-5 flex gap-2">
                    <Button variant="outline" onClick={() => setEditing(true)}>
                      Change
                    </Button>
                    <Confirm
                      title="Remove the identity provider?"
                      description="Nobody can sign in with it any more until one is set up again. Signed-in sessions stay until they expire."
                      confirm="Remove"
                      onConfirm={() => remove.mutateAsync(undefined)}
                    >
                      <Button variant="ghost" className="text-destructive hover:text-destructive">
                        Remove
                      </Button>
                    </Confirm>
                  </div>
                )}
              </section>
            )}
            {p && !p.staff && !editing && <MFASection path={path} idp={p} />}
            {register}
          </>
        )}
      </Loadable>
    </>
  )
}

function EditIdentityProvider({ path, current, onClose }: { path: string; current: IdentityProvider | null; onClose: () => void }) {
  const [v, setV] = useState({
    issuer: current?.issuer ?? '',
    client_id: current?.client_id ?? '',
    secret: '',
    scopes: current?.scopes?.join(', ') ?? '',
    groups_claim: current?.groups_claim ?? '',
    secret_expires: current?.secret_expires ?? '',
  })
  const save = useChange((p: IdentityProvider) => api('PUT', path, p), [path])
  const set = (k: keyof typeof v) => (e: React.ChangeEvent<HTMLInputElement>) => setV({ ...v, [k]: e.target.value })
  return (
    <FormPanel
      title={current ? 'Change the identity provider' : 'Set up an identity provider'}
      submit="Check and save"
      pending={save.isPending}
      error={save.error}
      onCancel={onClose}
      onSubmit={() => {
        const p: IdentityProvider = { issuer: v.issuer, client_id: v.client_id }
        if (v.secret) p.client_secret = v.secret
        if (v.scopes) p.scopes = list(v.scopes)
        if (v.groups_claim) p.groups_claim = v.groups_claim
        if (v.secret_expires) p.secret_expires = v.secret_expires
        save.mutate(p, { onSuccess: onClose })
      }}
    >
      <TextField id="idp-issuer" label="Issuer URL" type="url" required className="col-span-full" placeholder="https://login.microsoftonline.com/<tenant>/v2.0" value={v.issuer} onChange={set('issuer')} autoFocus />
      <TextField id="idp-client" label="Client ID" required value={v.client_id} onChange={set('client_id')} />
      <TextField
        id="idp-secret"
        label="Client secret"
        type="password"
        autoComplete="new-password"
        help={current?.client_secret_set ? 'Enter it again: saving replaces the stored secret.' : 'Leave empty for a public client.'}
        value={v.secret}
        onChange={set('secret')}
      />
      <TextField id="idp-scopes" label="Extra scopes" placeholder="groups" value={v.scopes} onChange={set('scopes')} />
      <TextField id="idp-groups" label="Groups claim" placeholder="groups" value={v.groups_claim} onChange={set('groups_claim')} />
      <TextField
        id="idp-expires"
        label="Secret expires"
        type="date"
        help="As the provider shows it, such as Entra under Certificates & secrets. An alert opens 30 days before."
        value={v.secret_expires}
        onChange={set('secret_expires')}
      />
    </FormPanel>
  )
}
