import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Loader2 } from 'lucide-react'
import type { Instance, SetupState } from '@/api/types.gen'
import { Choices } from '@/components/choice'
import { ActionError, CopyButton, ErrorState, Mono, NAME_HELP, NAME_PATTERN, TextField } from '@/components/common'
import { Button } from '@/components/ui/button'
import { request } from '@/lib/api'
import { shortName } from '@/lib/names'
import { ACCOUNT_TYPES, providerBody, providerKind, tenantOf, type AccountType, type ProviderKind } from '@/lib/setup'

// Setup in the browser, at /setup. The one-time link puts its token in the
// fragment; openSetup trades it for a session cookie before anything shows.
export async function openSetup(): Promise<{ state: SetupState | null; error: unknown }> {
  const token = location.hash.slice(1)
  if (token) history.replaceState(null, '', location.pathname + location.search)
  let error: unknown = null
  if (token) {
    try {
      await request('POST', '/setup/api/session', { token })
    } catch (err) {
      error = err
    }
  }
  try {
    const state = await request<SetupState>('GET', '/setup/api/state')
    // A used link does not matter to a browser that is already in.
    return { state, error: state.session ? null : error }
  } catch (err) {
    return { state: null, error: error ?? err }
  }
}

// signin only shows to someone who comes back after a sign-in that failed or
// was left halfway; otherwise the provider step leads straight into it.
type Step = 'who' | 'provider' | 'signin'
const STEPS: Step[] = ['who', 'provider']

const PROBLEMS: Record<string, string> = {
  session: 'This setup session has ended, or it was started in another browser.',
  refused: 'The identity provider did not let you sign in. Check that your account may use the application, then try again.',
  rejected: 'The sign-in could not be completed. The usual cause is a client secret that was copied wrong: copy its value, not its ID.',
  unreachable: 'The identity provider could not be reached. Check its settings, then try again.',
  failed: 'You signed in, but the setup could not be saved. The server log says why.',
}

export function Setup({ state, error }: { state: SetupState | null; error: unknown }) {
  useEffect(() => {
    document.title = 'Set up SecureTunnel'
  }, [])
  const problem = PROBLEMS[new URLSearchParams(location.search).get('problem') ?? '']
  if (!state)
    return (
      <Page>
        <ErrorState error={error} retry={() => location.reload()} />
      </Page>
    )
  if (!state.session) return <NoSession needed={state.needed} error={error} />
  return <Wizard state={state} problem={problem} />
}

function Page({ progress, children }: { progress?: { at: number; of: number }; children: ReactNode }) {
  return (
    <div className="min-h-dvh">
      <header className="border-b">
        <div className="mx-auto flex h-14 max-w-xl items-center justify-between gap-4 px-4 sm:px-0">
          <span className="font-semibold tracking-tight">SecureTunnel</span>
          {progress && (
            <div className="flex items-center gap-3">
              <span className="text-sm text-muted-foreground">
                Step {progress.at} of {progress.of}
              </span>
              <progress value={progress.at} max={progress.of} aria-label="Setup progress" className="progress w-24" />
            </div>
          )}
        </div>
      </header>
      <main className="mx-auto max-w-xl px-4 py-12 sm:px-0">{children}</main>
    </div>
  )
}

// Heading takes the focus when a step opens, so screen readers and the
// keyboard start at the top of it.
function Heading({ title, children }: { title: string; children?: ReactNode }) {
  const ref = useRef<HTMLHeadingElement>(null)
  useEffect(() => ref.current?.focus(), [title])
  return (
    <div className="mb-8">
      <h1 ref={ref} tabIndex={-1} className="text-3xl font-semibold tracking-tight text-balance outline-none">
        {title}
      </h1>
      {children && <p className="mt-2 text-muted-foreground">{children}</p>}
    </div>
  )
}

const LINK_COMMAND = 'docker compose exec securetunnel st server setup-link -config /etc/securetunnel/server.yaml'

function NoSession({ needed, error }: { needed: boolean; error: unknown }) {
  return (
    <Page>
      <Heading title={needed ? 'Open your setup link' : 'This server is set up'}>
        {needed
          ? 'This SecureTunnel server is new. Only someone with access to the server can set it up, with a one-time link.'
          : 'Sign in to the console to manage it. If staff sign-in no longer works, a one-time link made on the server repairs it.'}
      </Heading>
      <ActionError error={error} />
      {!needed && (
        <Button asChild className="mb-8">
          <a href="/">Go to sign-in</a>
        </Button>
      )}
      <p className="text-sm">To get a link, run this in the folder with your Compose file:</p>
      <div className="mt-3 flex items-start gap-3 rounded-md bg-graphite px-3 py-2">
        <code className="min-w-0 flex-1 font-mono text-[0.8125rem] break-words whitespace-pre-wrap text-graphite-code">{LINK_COMMAND}</code>
        <CopyButton text={LINK_COMMAND} className="border-graphite-muted/40 bg-transparent text-graphite-foreground hover:bg-graphite-2 hover:text-graphite-foreground" />
      </div>
      <p className="mt-3 text-sm text-muted-foreground">Without Docker, run the part that starts with “st” and give it your own config file.</p>
    </Page>
  )
}

function Wizard({ state, problem }: { state: SetupState; problem?: string }) {
  const saved = state.instance.org ? state.instance : null
  const idp = state.identity_provider
  const [step, setStep] = useState<Step>(() => (state.recover ? (problem && idp ? 'signin' : 'provider') : !saved ? 'who' : idp ? 'signin' : 'provider'))
  const [type, setType] = useState<AccountType | ''>((saved?.type as AccountType) ?? '')
  const [name, setName] = useState(saved?.name ?? '')
  const [slug, setSlug] = useState(saved?.org ?? '')
  const [ownSlug, setOwnSlug] = useState(!!saved && saved.org !== shortName(saved.name ?? ''))
  const [editSlug, setEditSlug] = useState(ownSlug || !state.default_domain)
  const [kind, setKind] = useState<ProviderKind | ''>(idp ? providerKind(idp.issuer) : '')
  const [form, setForm] = useState({
    tenant: idp ? tenantOf(idp.issuer) : '',
    issuer: idp?.issuer ?? '',
    client: idp?.client_id ?? '',
    secret: '',
    expires: idp?.secret_expires ?? '',
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [note, setNote] = useState(problem)

  const steps = state.recover ? STEPS.slice(1) : STEPS
  const at = steps.indexOf(step === 'signin' ? 'provider' : step)
  const go = (s: Step) => {
    setError(null)
    setNote(undefined)
    setStep(s)
  }
  const save = async (path: string, body: unknown, next: () => void) => {
    setBusy(true)
    setError(null)
    try {
      await request('PUT', path, body)
      next()
    } catch (err) {
      setError(err)
      // A short name the server refuses can be changed where it shows.
      if (path.endsWith('/instance')) setEditSlug(true)
      setBusy(false)
    }
  }
  const submit = () => {
    if (step === 'who')
      void save('/setup/api/instance', { type, name: name.trim() || slug, org: slug } satisfies Instance, () => {
        setBusy(false)
        go('provider')
      })
    // The button stays busy until the identity provider's page is there.
    if (step === 'provider' && kind) void save('/setup/api/identity-provider', providerBody(kind, form), () => location.assign('/setup/login'))
  }
  const ready = step === 'who' ? !!type && !!slug : !!kind
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [k]: e.target.value })

  return (
    <Page progress={{ at: at + 1, of: steps.length }}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          submit()
        }}
      >
        {step === 'who' && (
          <>
            <Heading title="Who is this for?">You can change this later. It never leaves this server.</Heading>
            <Choices
              name="type"
              legend="Who is this for?"
              options={ACCOUNT_TYPES}
              value={type}
              onChange={(t) => {
                setType(t)
                if (t === 'solo' && !name) {
                  setName('Home')
                  setSlug('home')
                }
                if (t !== 'solo' && name === 'Home') {
                  setName('')
                  if (!ownSlug) setSlug('')
                }
              }}
            />
            {type && (
              <div className="mt-8 grid gap-3">
                <TextField
                  id="setup-name"
                  label={type === 'solo' ? 'Name' : 'Company name'}
                  required
                  maxLength={200}
                  placeholder={type === 'solo' ? 'Home' : 'Acme IT'}
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value)
                    if (!ownSlug) setSlug(shortName(e.target.value))
                  }}
                />
                {editSlug ? (
                  <TextField
                    id="setup-slug"
                    label="Short name"
                    required
                    pattern={NAME_PATTERN}
                    maxLength={63}
                    help={`${NAME_HELP} It is part of your addresses and cannot be changed later.`}
                    value={slug}
                    onChange={(e) => {
                      const v = e.target.value.toLowerCase()
                      setSlug(v)
                      setOwnSlug(v !== '' && v !== shortName(name))
                    }}
                  />
                ) : (
                  slug && (
                    <p className="text-sm text-muted-foreground">
                      Your services get addresses such as{' '}
                      <span className="font-mono text-[0.8125rem] break-all text-foreground">
                        wiki.{slug}.{state.default_domain}
                      </span>
                      . That part stays.{' '}
                      <Button type="button" variant="link" className="h-auto p-0" onClick={() => setEditSlug(true)}>
                        Shorten it
                      </Button>
                    </p>
                  )
                )}
              </div>
            )}
          </>
        )}
        {step === 'provider' && (
          <>
            <Heading title={state.recover ? 'Repair staff sign-in' : 'How do people sign in?'}>
              {state.recover
                ? 'Enter the settings again, for example with a new client secret. Whoever signs in next becomes a staff admin.'
                : 'SecureTunnel has no passwords of its own. People sign in with the accounts they already have.'}
            </Heading>
            <Choices
              name="provider"
              legend="Identity provider"
              value={kind}
              onChange={(k) => {
                if (k !== kind && k === 'other' && providerKind(form.issuer) !== 'other') setForm({ ...form, issuer: '' })
                setKind(k)
                setError(null)
              }}
              options={[
                { id: 'microsoft', title: 'Microsoft', text: 'Microsoft 365 or Entra ID.' },
                { id: 'google', title: 'Google', text: 'Google Workspace, or personal Google accounts.' },
                { id: 'other', title: 'Another provider', text: 'Any with OpenID Connect, such as Keycloak, Okta or Authentik.' },
              ]}
            />
            {kind && (
              <section className="mt-8 border-t pt-8">
                <Instructions kind={kind} uris={state.redirect_uris} />
                <div className="mt-6 grid gap-5">
                  {kind === 'other' && <TextField id="setup-issuer" label="Issuer URL" type="url" required placeholder="https://id.example.com/realms/main" value={form.issuer} onChange={set('issuer')} />}
                  <TextField id="setup-client" label={kind === 'microsoft' ? 'Application (client) ID' : 'Client ID'} required value={form.client} onChange={set('client')} />
                  {kind === 'microsoft' && <TextField id="setup-tenant" label="Directory (tenant) ID" required pattern="[A-Za-z0-9.\-]+" value={form.tenant} onChange={set('tenant')} />}
                  <TextField
                    id="setup-secret"
                    label="Client secret"
                    type="password"
                    autoComplete="new-password"
                    required={kind !== 'other'}
                    help={kind === 'microsoft' ? 'The secret’s Value, not its Secret ID.' : kind === 'other' ? 'Leave empty for a public client.' : undefined}
                    value={form.secret}
                    onChange={set('secret')}
                  />
                  {kind !== 'google' && (
                    <TextField id="setup-expires" label="Secret expires (optional)" type="date" help="You get an alert 30 days before." value={form.expires} onChange={set('expires')} />
                  )}
                </div>
              </section>
            )}
          </>
        )}
        {step === 'signin' && (
          <>
            <Heading title="Sign in to finish">
              {state.recover ? 'The account you sign in with becomes a staff admin.' : 'The account you sign in with becomes the first admin. You can add others in the console.'}
            </Heading>
            {note && (
              <p role="alert" className="mb-6 rounded-lg border border-destructive/40 p-4 text-sm text-destructive">
                {note}
              </p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <Button asChild size="lg">
                <a href="/setup/login">Sign in with {kind === 'microsoft' ? 'Microsoft' : kind === 'google' ? 'Google' : 'your provider'}</a>
              </Button>
              <Button type="button" variant="ghost" size="lg" onClick={() => go('provider')}>
                Change the settings
              </Button>
            </div>
          </>
        )}
        {error ? (
          <div className="mt-6">
            <ActionError error={error} />
          </div>
        ) : null}
        {step !== 'signin' && (
          <div className="mt-8 flex items-center justify-between gap-2">
            {at > 0 ? (
              <Button type="button" variant="ghost" onClick={() => go(steps[at - 1])}>
                Back
              </Button>
            ) : (
              <span />
            )}
            <Button type="submit" disabled={!ready || busy}>
              {busy && <Loader2 className="animate-spin" />}
              {step === 'provider' ? 'Continue to sign in' : 'Continue'}
            </Button>
          </div>
        )}
        {step === 'provider' && kind && <p className="mt-3 text-right text-sm text-muted-foreground">{state.recover ? 'The account you sign in with becomes a staff admin.' : 'The account you sign in with becomes the first admin.'}</p>}
      </form>
    </Page>
  )
}

function Instructions({ kind, uris }: { kind: ProviderKind; uris: string[] }) {
  const list = (some: string[]) => (
    <ul className="mt-2 grid gap-2">
      {some.map((u) => (
        <li key={u} className="flex flex-wrap items-center gap-2">
          <Mono className="break-all">{u}</Mono>
          <CopyButton text={u} />
        </li>
      ))}
    </ul>
  )
  const addresses = list(uris)
  const both = uris.length > 1 ? 'both addresses' : 'this address'
  return (
    <>
      <h2 className="font-semibold">{kind === 'microsoft' ? 'Register an app in Microsoft Entra' : kind === 'google' ? 'In the Google Cloud console' : 'At your provider'}</h2>
      <ol className="mt-3 list-decimal space-y-3 pl-5 text-sm marker:text-muted-foreground">
        {kind === 'microsoft' && (
          <>
            <li>
              In the{' '}
              <a href="https://entra.microsoft.com" target="_blank" rel="noreferrer" className="font-medium text-primary underline underline-offset-4">
                Entra admin center
              </a>
              , go to App registrations, New registration:
              <ul className="mt-2 list-disc space-y-2 pl-5">
                <li>Name: for example “SecureTunnel”.</li>
                <li>Supported account types: accounts in this organizational directory only.</li>
                <li>Redirect URI: platform Web, with this address:{list(uris.slice(0, 1))}</li>
              </ul>
            </li>
            {uris.length > 1 && (
              <li>
                Under Authentication, add {uris.length > 2 ? 'these redirect URIs' : 'a second redirect URI'} to Web:{list(uris.slice(1))}
              </li>
            )}
            <li>On the Overview page, copy the Application (client) ID and the Directory (tenant) ID.</li>
            <li>Under Certificates &amp; secrets, create a client secret and copy its Value, not its Secret ID. Entra shows it only once.</li>
            <li>Under Token configuration, add the optional claims “email” and “amr” to the ID token. The second one tells whether you used multi-factor authentication.</li>
            <li>Optional: under Enterprise applications, open the same app, set Assignment required to Yes, and assign who may sign in.</li>
          </>
        )}
        {kind === 'google' && (
          <>
            <li>
              Under Google Auth Platform, Audience, choose Internal if you use Google Workspace. With External, any Google account can sign in, so give each app a list of who may open it.
            </li>
            <li>
              Under Clients, create a client of the type Web application, with {both} as authorized redirect URIs:{addresses}
            </li>
            <li>Copy the client ID and the client secret.</li>
          </>
        )}
        {kind === 'other' && (
          <>
            <li>Create an OpenID Connect web application, a confidential client with the authorization code flow.</li>
            <li>
              Register {both} as redirect URIs:{addresses}
            </li>
            <li>Make sure the ID token includes the person’s email address.</li>
          </>
        )}
      </ol>
    </>
  )
}
