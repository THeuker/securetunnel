import { Link } from 'react-router'
import type { PolicyTemplate } from '@/api/types.gen'
import type { Scope } from '@/App'
import { isStaff, useGet } from '@/lib/api'
import { useSession } from '@/lib/session'
import { describeForOrg, labelOfTemplate } from '@/lib/templates'

// ProviderRules shows an organization the policy templates that apply to
// it. Only the provider can change them.
export function ProviderRules({ scope, cedar }: { scope: Scope; cedar: boolean }) {
  const { me } = useSession()
  const templates = useGet<PolicyTemplate[]>(`${scope.base}/policy-templates`)
  if (!templates.data?.length) return null
  return (
    <section aria-labelledby="provider-rules" className="mb-6 rounded-lg border p-4">
      <h3 id="provider-rules" className="font-semibold">
        Set by your provider
      </h3>
      <p className="mt-1 text-sm text-muted-foreground">
        These hold for every service with sign-in, whatever is set below.{' '}
        {isStaff(me) && (
          <Link to="/provider/policy-templates" className="font-medium text-foreground underline underline-offset-4">
            Policy templates
          </Link>
        )}
      </p>
      <ul className="mt-3 grid gap-3 text-sm">
        {templates.data.map((t) => (
          <li key={t.name}>
            <span className="font-medium">{labelOfTemplate(t)}</span>
            {t.description && <span className="block text-muted-foreground">{t.description}</span>}
            {t.kind === 'addresses' && <span className={'block break-words ' + (t.missing ? 'text-warning' : 'text-muted-foreground')}>{describeForOrg(t)}</span>}
            {t.error && <span className="block text-destructive">No longer valid, so services with sign-in refuse everyone.</span>}
            {cedar && t.text && <pre className="mt-2 overflow-auto rounded-md bg-graphite p-3 font-mono text-[0.8125rem] text-graphite-foreground">{t.text}</pre>}
          </li>
        ))}
      </ul>
    </section>
  )
}
