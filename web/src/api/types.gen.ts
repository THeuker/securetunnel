// Code generated from internal/api by TestTypeScript. DO NOT EDIT.
// Run: go test ./internal/api -run TypeScript -update

export type Role = "viewer" | "operator" | "admin"

export interface Organization {
  id: string
  slug: string
  name: string
  created_at: string
  open_alerts?: number
  staff_sign_in?: boolean
  office_ips?: string[]
}

export interface OfficeIPs {
  office_ips: string[]
}

export interface Site {
  id: string
  org: string
  name: string
  created_at: string
}

export interface Connector {
  id: string
  org: string
  site: string
  name: string
  status: string
  cert_not_after?: string
  last_seen?: string
  created_at: string
  tunnels?: number
  edges?: Record<string, number>
  version?: string
  config_version?: number
  config_current: boolean
  config_error?: string
}

export interface Edge {
  id: string
  name: string
  status: string
  last_seen?: string
  created_at: string
  builtin?: boolean
  health?: string
  health_error?: string
  address?: string
  no_certificates?: string[]
  connectors: number
  waiting?: WaitingConnector[]
  waiting_count?: number
  ready: boolean
  version?: string
  config_version?: number
  config_current: boolean
  config_error?: string
}

export interface WaitingConnector {
  org: string
  site: string
  name: string
  old?: boolean
}

export interface EdgeUpdate {
  address: string
}

export interface EdgesDNS {
  names: string[]
  api?: string
  api_address?: string
  api_exposed?: boolean
  edges: EdgeDNS[]
}

export interface EdgeDNS {
  name: string
  addresses: string[]
  state: string
}

export interface Resource {
  id?: string
  org?: string
  name: string
  label?: string
  type: string
  hostname?: string
  listen_port?: number
  site: string
  target: string
  scheme?: string
  server_name?: string
  insecure_skip_verify?: boolean
  access?: string
  allow_emails?: string[]
  allow_domains?: string[]
  allow_groups?: string[]
  allow_guests?: string[]
  pin?: string
  pin_id?: string
  allow_service_tokens?: string[]
  policy_only?: boolean
  allow_ips?: string[]
  rate_limit?: number
  share_connections?: boolean
  created_at?: string
}

export interface Domain {
  name: string
  org?: string
  verified: boolean
  verified_at?: string
  lapsed_at?: string
  txt_name?: string
  txt_value?: string
  created_at?: string
}

export interface DomainDNS {
  proven: boolean
  edge?: string[]
  wildcard: HostDNS
  hosts: HostDNS[]
}

export interface HostDNS {
  hostname: string
  resource?: string
  state: string
  found?: string[]
  certificate: boolean
}

export interface Policy {
  name: string
  org?: string
  description?: string
  text: string
  disabled?: boolean
  created_at?: string
  updated_at?: string
  error?: string
}

export interface PolicyTemplate {
  name: string
  label?: string
  description?: string
  kind: string
  allow_ips?: string[]
  office_ips?: boolean
  text: string
  disabled?: boolean
  all_orgs?: boolean
  orgs?: string[]
  created_at?: string
  updated_at?: string
  error?: string
  missing?: boolean
}

export interface PolicyTest {
  resource: string
  email?: string
  groups?: string[]
  service_token?: string
  name?: string
  guest?: boolean
  method?: string
  path?: string
  ip?: string
  time?: string
  with_policies?: Policy[]
  with_template?: PolicyTemplate
}

export interface PolicyTestResult {
  allowed: boolean
  policies: string[]
  errors?: string[]
}

export interface IdentityProvider {
  issuer: string
  client_id: string
  client_secret?: string
  client_secret_set?: boolean
  scopes?: string[]
  groups_claim?: string
  redirect_uri?: string
  console_redirect_uri?: string
  secret_expires?: string
  staff?: boolean
  created_at?: string
}

export interface User {
  id: string
  guest?: boolean
  pin_for?: string
  org: string
  subject: string
  email: string
  name: string
  groups: string[]
  created_at: string
  last_login: string
}

export interface EnrollmentToken {
  token: string
  kind: string
  org?: string
  site?: string
  name: string
  expires_at: string
  ca_sha256: string
  server?: string
  address?: string
  ports?: string[]
}

export interface CreateEnrollmentToken {
  name: string
  address?: string
}

export interface AuditEvent {
  id: number
  time: string
  actor: string
  org?: string
  action: string
  target: string
  detail?: string
}

export interface AccessEvent {
  id?: number
  time: string
  until: string
  org?: string
  resource: string
  who?: string
  client?: string
  outcome: string
  reason?: string
  status?: number
  method?: string
  path?: string
  count: number
  ms: number
}

export interface Admin {
  id: string
  org?: string
  email: string
  role: string
  name?: string
  signed_in_before: boolean
  created_at?: string
  last_login?: string
}

export interface APIToken {
  id: string
  name: string
  org?: string
  role?: string
  admin?: string
  token?: string
  expires_at?: string
  ttl?: string
  created_at?: string
  last_used?: string
}

export interface ServiceToken {
  id: string
  name: string
  org?: string
  token?: string
  expires_at?: string
  ttl?: string
  created_at?: string
  last_used?: string
}

export interface Whoami {
  tour?: boolean
  address?: string
  actor: string
  kind: string
  org?: string
  role: string
  email?: string
  name?: string
}

export interface Settings {
  auth_url?: string
  console_url?: string
  redirect_uri?: string
  console_redirect_uri?: string
  server?: string
  default_domain?: string
  edge_host?: string
  any_hostname?: boolean
  version?: string
  email?: boolean
  instance: Instance
}

export interface OrgContents {
  sites: number
  connectors: number
  resources: number
  users: number
  admins: number
}

export interface Alert {
  id: number
  org?: string
  kind: string
  subject: string
  label: string
  detail?: string
  link?: string
  opened_at: string
  resolved_at?: string
}

export interface Channel {
  id: string
  org?: string
  name: string
  type: string
  target?: string
  hint?: string
  kinds?: string[]
  secret?: string
  last_ok?: string
  last_error?: string
  last_error_at?: string
  created_at: string
}

export interface ChannelTest {
  ok: boolean
  error?: string
}

export interface Instance {
  type: string
  name?: string
  org?: string
}

export interface UpdateInstance {
  type?: string
  name?: string
  checklist?: boolean
}

export interface Checklist {
  network: boolean
  app: boolean
  user: boolean
  notifications: boolean
  staff: boolean
  customer: boolean
  dismissed: boolean
}

export interface ResourceCheck {
  result: string
  status?: number
  detail?: string
}

export interface ResetRequest {
  confirm: string
  keep_copy: boolean
}

export interface ResetResult {
  setup_url: string
  copy?: string
}

export interface SetupState {
  needed: boolean
  session: boolean
  recover?: boolean
  instance: Instance
  identity_provider?: IdentityProvider
  redirect_uris: string[]
  default_domain?: string
}

export interface Error {
  error: string
}
