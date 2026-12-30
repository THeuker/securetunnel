import { useEffect, useState, type ComponentType } from 'react'
import { Navigate, NavLink, Outlet, useLocation, useNavigate, useParams, createHashRouter, RouterProvider } from 'react-router'
import { ChevronDown, CircleHelp, LogOut } from 'lucide-react'
import type { Organization, Role } from '@/api/types.gen'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { api, can, isStaff, roleLabel, useGet, enc } from '@/lib/api'
import { useSession } from '@/lib/session'
import { cn } from '@/lib/utils'
import { Checklist } from '@/components/checklist'
import { OrgActions } from '@/components/org-actions'
import { Tour } from '@/components/tour'
import { GeneralPage } from '@/pages/general'
import { OrganizationsPage } from '@/pages/organizations'
import { ResourcesPage } from '@/pages/resources'
import { SitesPage } from '@/pages/sites'
import { DomainsPage } from '@/pages/domains'
import { AccessPage } from '@/pages/access'
import { PublishPage } from '@/pages/publish'
import { UsersPage } from '@/pages/users'
import { OrgSignInPage, ProviderSignInPage } from '@/pages/sign-in'
import { AdminsPage } from '@/pages/admins'
import { TokensPage } from '@/pages/tokens'
import { ServiceTokensPage } from '@/pages/service-tokens'
import { AccessLogPage } from '@/pages/access-log'
import { AuditPage } from '@/pages/audit'
import { EdgesPage } from '@/pages/edges'
import { AlertsPage } from '@/pages/alerts'
import { NotificationsPage } from '@/pages/notifications'
import { PolicyTemplatesPage } from '@/pages/policy-templates'

// Scope is where a page acts: one organization, or the whole provider.
export type Scope = { kind: 'org'; org: string; base: string } | { kind: 'provider'; base: '' }

interface Tab {
  id: string
  label: string
  need: Role
  page: ComponentType<{ scope: Scope }>
}

const ORG_TABS: Tab[] = [
  { id: 'resources', label: 'Resources', need: 'viewer', page: ResourcesPage },
  { id: 'policies', label: 'Access', need: 'viewer', page: AccessPage },
  { id: 'sites', label: 'Sites and connectors', need: 'viewer', page: SitesPage },
  { id: 'alerts', label: 'Alerts', need: 'viewer', page: AlertsPage },
  { id: 'access-log', label: 'Access log', need: 'viewer', page: AccessLogPage },
  { id: 'domains', label: 'Domains', need: 'viewer', page: DomainsPage },
  { id: 'users', label: 'Users', need: 'viewer', page: UsersPage },
  { id: 'service-tokens', label: 'Service tokens', need: 'viewer', page: ServiceTokensPage },
  { id: 'sign-in', label: 'Sign-in', need: 'viewer', page: OrgSignInPage },
  { id: 'notifications', label: 'Notifications', need: 'viewer', page: NotificationsPage },
  { id: 'admins', label: 'Admins', need: 'admin', page: AdminsPage },
  { id: 'tokens', label: 'API tokens', need: 'admin', page: TokensPage },
  { id: 'audit', label: 'Audit log', need: 'viewer', page: AuditPage },
]

// Publishing is a task, not a section, so it has no tab of its own.
const PUBLISH: Tab = { id: 'publish', label: 'Publish a service', need: 'operator', page: PublishPage }

const PROVIDER_TABS: Tab[] = [
  { id: 'edges', label: 'Edges', need: 'viewer', page: EdgesPage },
  { id: 'policy-templates', label: 'Policy templates', need: 'viewer', page: PolicyTemplatesPage },
  { id: 'alerts', label: 'Alerts', need: 'viewer', page: AlertsPage },
  { id: 'notifications', label: 'Notifications', need: 'viewer', page: NotificationsPage },
  { id: 'staff', label: 'Staff', need: 'admin', page: AdminsPage },
  { id: 'tokens', label: 'API tokens', need: 'admin', page: TokensPage },
  { id: 'sign-in', label: 'Staff sign-in', need: 'admin', page: ProviderSignInPage },
  { id: 'general', label: 'General', need: 'admin', page: GeneralPage },
  { id: 'audit', label: 'Audit log', need: 'viewer', page: AuditPage },
]

// useOnlyOrg returns the organization of someone who set the server up for
// themselves or their company and has just the one: they do not need a list
// of organizations. undefined means it is not known yet.
function useOnlyOrg(): Organization | null | undefined {
  const { me, settings } = useSession()
  const single = isStaff(me) && settings.instance.type !== 'msp'
  const orgs = useGet<Organization[]>(single ? '/orgs' : null)
  if (!single || orgs.isError) return null
  if (!orgs.data) return undefined
  return orgs.data.length === 1 ? orgs.data[0] : null
}

function Shell() {
  const { me } = useSession()
  const only = useOnlyOrg()
  const [tour, setTour] = useState(!!me.tour)
  // The tour stays until the page it leads to is there: the page under it
  // may redirect by itself, and would win.
  const [leaving, setLeaving] = useState('')
  const { pathname } = useLocation()
  const navigate = useNavigate()
  useEffect(() => {
    if (!leaving || pathname !== leaving) return
    setTour(false)
    setLeaving('')
  }, [leaving, pathname])
  const endTour = (to?: string) => {
    if (me.tour) void api('POST', '/me/tour').catch(() => {})
    if (!to) return setTour(false)
    setLeaving(to)
    void navigate(to)
  }
  return (
    <div className="min-h-dvh">
      <header className="sticky top-0 z-30 border-b bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/80">
        <div className="mx-auto flex h-14 max-w-7xl items-center gap-3 px-4 sm:gap-6 sm:px-6">
          <NavLink to="/" className="font-semibold tracking-tight whitespace-nowrap" aria-label="SecureTunnel console home">
            SecureTunnel
          </NavLink>
          {isStaff(me) && (
            <nav aria-label="Sections" className="flex gap-1">
              {only ? <TopLink to={`/orgs/${enc(only.slug)}`} also="/" label="Network" /> : <TopLink to="/orgs" also="/" label="Organizations" />}
              <TopLink to="/provider" label={only ? 'Settings' : 'Provider'} />
            </nav>
          )}
          <div className="ml-auto min-w-0">
            <UserMenu onTour={() => setTour(true)} />
          </div>
        </div>
      </header>
      {tour ? <Tour onDone={endTour} /> : <Outlet />}
    </div>
  )
}

function TopLink({ to, label, also }: { to: string; label: string; also?: string }) {
  const { pathname } = useLocation()
  return (
    <NavLink
      to={to}
      end={false}
      className={({ isActive }) =>
        cn(
          'rounded-md px-3 py-1.5 text-sm font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground',
          (isActive || pathname === also) && 'bg-accent text-accent-foreground',
        )
      }
    >
      {label}
    </NavLink>
  )
}

function UserMenu({ onTour }: { onTour: () => void }) {
  const { me } = useSession()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" className="w-full max-w-[16rem] min-w-0 gap-2">
          <span className="truncate">{me.email || me.actor}</span>
          <ChevronDown className="opacity-60" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-64">
        <DropdownMenuLabel className="font-normal">
          <span className="block truncate font-medium">{me.name || me.email || me.actor}</span>
          <span className="block text-xs text-muted-foreground">
            {roleLabel(me.role)}, {me.org ? `organization ${me.org}` : 'provider staff'}
          </span>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={onTour}>
          <CircleHelp />
          How it works
        </DropdownMenuItem>
        <DropdownMenuItem
          onSelect={() => {
            const f = document.getElementById('signout') as HTMLFormElement | null
            f?.requestSubmit()
          }}
        >
          <LogOut />
          Sign out
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function Tabs({ tabs, base, label }: { tabs: Tab[]; base: string; label: string }) {
  return (
    <nav aria-label={label} className="-mb-px flex gap-1 overflow-x-auto [scrollbar-width:none]">
      {tabs.map((t) => (
        <NavLink
          key={t.id}
          to={`${base}/${t.id}`}
          className={({ isActive }) =>
            cn(
              'border-b-2 border-transparent px-3 py-2.5 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground',
              isActive && 'border-primary text-foreground',
            )
          }
        >
          {t.label}
        </NavLink>
      ))}
    </nav>
  )
}

function ContextHeader({ title, subtitle, tabs, base, label, side }: { title: string; subtitle: string; tabs: Tab[]; base: string; label: string; side?: React.ReactNode }) {
  return (
    <div className="border-b">
      <div className="mx-auto max-w-7xl px-4 pt-6 sm:px-6">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
            <p className="text-sm text-muted-foreground">{subtitle}</p>
          </div>
          {side}
        </div>
        <Tabs tabs={tabs} base={base} label={label} />
      </div>
    </div>
  )
}

function OrgSwitcher({ org, tab }: { org: string; tab: string }) {
  const orgs = useGet<Organization[]>('/orgs')
  const navigate = useNavigate()
  const items = orgs.data ?? [{ slug: org, name: org } as Organization]
  return (
    <div className="flex items-center gap-2 text-sm text-muted-foreground">
      <label htmlFor="org-switch" className="whitespace-nowrap">
        Switch to
      </label>
      <Select value={org} onValueChange={(v) => navigate(`/orgs/${enc(v)}/${tab}`)}>
        <SelectTrigger id="org-switch" className="w-52 text-foreground">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {items.map((o) => (
            <SelectItem key={o.slug} value={o.slug}>
              {o.name || o.slug}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  )
}

function OrgArea() {
  const { me } = useSession()
  const only = useOnlyOrg()
  const { org = '', tab } = useParams()
  const tabs = ORG_TABS.filter((t) => can(me, t.need))
  const current = tab === PUBLISH.id ? PUBLISH : tabs.find((t) => t.id === tab)
  // Organization admins get only their own organization here.
  const orgs = useGet<Organization[]>('/orgs')
  const name = orgs.data?.find((o) => o.slug === org)?.name || org
  useEffect(() => {
    document.title = `${current?.label ?? 'Organization'} - ${name} - SecureTunnel console`
  }, [current, name])
  if (!isStaff(me) && org !== me.org) return <Navigate to={`/orgs/${enc(me.org!)}/${tab ?? 'resources'}`} replace />
  if (!current) return <Navigate to={`/orgs/${enc(org)}/${tabs[0].id}`} replace />
  const Page = current.page
  return (
    <>
      <ContextHeader
        title={name}
        subtitle={name !== org ? org : 'Organization'}
        tabs={tabs}
        base={`/orgs/${enc(org)}`}
        label="Organization"
        side={
          <div className="flex flex-wrap items-center gap-4">
            <OrgActions org={org} name={name} />
            {isStaff(me) && !only && <OrgSwitcher org={org} tab={current.id} />}
          </div>
        }
      />
      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
        {only && current.id === 'resources' && <Checklist />}
        <Page key={org + '/' + current.id} scope={{ kind: 'org', org, base: `/orgs/${enc(org)}` }} />
      </main>
    </>
  )
}

function ProviderArea() {
  const { me } = useSession()
  const only = useOnlyOrg()
  const title = only ? 'Settings' : 'Provider'
  const { tab } = useParams()
  const tabs = PROVIDER_TABS.filter((t) => can(me, t.need))
  const current = tabs.find((t) => t.id === tab)
  useEffect(() => {
    document.title = `${current?.label ?? title} - ${title} - SecureTunnel console`
  }, [current, title])
  if (!isStaff(me)) return <Navigate to="/" replace />
  if (!current) return <Navigate to={`/provider/${tabs[0].id}`} replace />
  const Page = current.page
  return (
    <>
      <ContextHeader title={title} subtitle="Edges, staff and settings for the whole instance" tabs={only ? tabs.filter((t) => t.id !== 'policy-templates') : tabs} base="/provider" label={title} />
      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
        <Page key={current.id} scope={{ kind: 'provider', base: '' }} />
      </main>
    </>
  )
}

function Home() {
  const { me } = useSession()
  const only = useOnlyOrg()
  useEffect(() => {
    document.title = 'Organizations - SecureTunnel console'
  }, [])
  if (!isStaff(me)) return <Navigate to={`/orgs/${enc(me.org!)}/resources`} replace />
  if (only === undefined) return null
  if (only) return <Navigate to={`/orgs/${enc(only.slug)}/resources`} replace />
  return (
    <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
      <Checklist />
      <OrganizationsPage />
    </main>
  )
}

const router = createHashRouter([
  {
    element: <Shell />,
    children: [
      { index: true, element: <Home /> },
      { path: 'orgs', element: <Home /> },
      { path: 'orgs/:org/:tab?/*', element: <OrgArea /> },
      { path: 'provider/:tab?', element: <ProviderArea /> },
      { path: '*', element: <Navigate to="/" replace /> },
    ],
  },
])

export function App() {
  return <RouterProvider router={router} />
}
