import type { ReactNode } from 'react'
import type { IdentityProvider, RequireMFA } from '@/api/types.gen'
import { Confirm, Mono } from '@/components/common'
import { Button } from '@/components/ui/button'
import { api, can, isStaff, useChange } from '@/lib/api'
import { useSession } from '@/lib/session'

// Multi-factor authentication of the admins who sign in to the console with
// this identity provider. The provider does it; here it can be required.
export function MFASection({ path, idp }: { path: string; idp: IdentityProvider }) {
  const { me } = useSession()
  const change = useChange((required: boolean) => api('PUT', `${path}/mfa`, { required } satisfies RequireMFA), [path])
  const org = path.startsWith('/orgs/')
  const who = org ? 'This organization’s admins' : 'Staff'
  // Staff do not sign in with a customer's provider, and can undo it.
  const customer = org && isStaff(me)
  return (
    <section className="mt-10" aria-labelledby="mfa">
      <h3 id="mfa" className="font-semibold">
        Multi-factor authentication
      </h3>
      <p className="mt-1 max-w-prose text-sm text-muted-foreground">
        {idp.require_mfa
          ? `Required. ${who} can only sign in to the console if the identity provider says they used it.`
          : `Not required here. ${who} can sign in to the console without it, unless the identity provider itself asks for it.`}
        {org && ' For people who open services, require it at the identity provider.'}
      </p>
      {!can(me, 'admin') ? null : idp.require_mfa ? (
        <Confirm
          title="Stop requiring multi-factor authentication?"
          description={`${who} can then sign in to the console without it, unless the identity provider itself asks for it.`}
          confirm="Stop requiring it"
          onConfirm={() => change.mutateAsync(false)}
        >
          <Button variant="ghost" className="mt-4 text-destructive hover:text-destructive">
            Stop requiring it
          </Button>
        </Confirm>
      ) : customer || me.mfa ? (
        <Confirm
          title="Require multi-factor authentication?"
          description={
            <>
              Who signed in without it is signed out now, and so is everyone who uses <Mono>st admin login</Mono>. API tokens keep working.
              {customer && ' Check first that this customer’s identity provider reports it, or their admins cannot sign in. You can turn it off again.'}
            </>
          }
          confirm="Require it"
          onConfirm={() => change.mutateAsync(true)}
        >
          <Button variant="outline" className="mt-4">
            Require it
          </Button>
        </Confirm>
      ) : (
        <div className="mt-4 max-w-prose rounded-lg border p-5 text-sm">
          <p className="font-medium">To require it, first sign in with it yourself.</p>
          <p className="mt-1 text-muted-foreground">
            {me.methods?.length
              ? `The identity provider says you signed in without it (${me.methods.join(', ')}).`
              : 'The identity provider did not say whether you used it this time.'}{' '}
            This way, nobody gets locked out.
          </p>
          <ol className="mt-3 list-decimal space-y-2 pl-5 marker:text-muted-foreground">
            {!me.methods?.length && <li>{report(idp.issuer)}</li>}
            <li>Make sure your account uses multi-factor authentication there.</li>
            <li>Sign out here, sign in again, and come back to this page.</li>
          </ol>
        </div>
      )}
    </section>
  )
}

// How to have a provider say it.
function report(issuer: string): ReactNode {
  if (issuer.startsWith('https://login.microsoftonline.com/')) {
    return (
      <>
        In the Entra admin center, open your app registration. Under Token configuration, add the optional claim <Mono>amr</Mono> to the ID token.
      </>
    )
  }
  if (issuer === 'https://accounts.google.com') {
    return 'In the Google Cloud console, open Google Auth Platform, Settings, Advanced settings, and turn on Authentication strength claims. Google only does this for published and verified apps.'
  }
  return (
    <>
      Have the identity provider put the claim <Mono>amr</Mono> in the ID token, with the value <Mono>mfa</Mono> for who used it.
    </>
  )
}
