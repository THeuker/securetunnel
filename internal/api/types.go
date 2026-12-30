// Package api holds the JSON types exchanged between the control plane, edges
// and connectors. Admin API request and response bodies live here too, so the
// CLI and tests share one definition.
package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// --- Admin API ---

type Organization struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	// OpenAlerts counts its open alerts, in the list of organizations.
	OpenAlerts int `json:"open_alerts,omitempty"`
	// StaffSignIn makes it sign in with the provider's own identity
	// provider, when it has none itself.
	StaffSignIn bool `json:"staff_sign_in,omitempty"`
	// OfficeIPs are the public addresses of its offices, which policy
	// templates can use. Only the provider sets them.
	OfficeIPs []string `json:"office_ips,omitempty"`
}

// OfficeIPs replaces an organization's office addresses.
type OfficeIPs struct {
	OfficeIPs []string `json:"office_ips"`
}

type Site struct {
	ID        string    `json:"id"`
	Org       string    `json:"org"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type Connector struct {
	ID           string     `json:"id"`
	Org          string     `json:"org"`
	Site         string     `json:"site"`
	Name         string     `json:"name"`
	Status       string     `json:"status"` // active, revoked
	CertNotAfter time.Time  `json:"cert_not_after,omitzero"`
	LastSeen     *time.Time `json:"last_seen,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	// Tunnels is how many tunnels to edges it had at its last report;
	// connectors from before v0.1.5 do not report it.
	Tunnels *int `json:"tunnels,omitempty"`
	// Edges is the same for each edge by name; connectors from before
	// v0.1.19 do not report it, and know only the control plane's edge.
	Edges map[string]int `json:"edges,omitempty"`
	AgentStatus
}

type Edge struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	// Builtin marks the edge running in the control plane process. It is
	// not enrolled and cannot be revoked; CreatedAt is when it started.
	Builtin bool `json:"builtin,omitempty"`
	// Health is set for the built-in edge: "healthy" when its HTTPS listener
	// answers the health check and it applied the latest config, otherwise
	// "unhealthy" with the reason in HealthError.
	Health      string `json:"health,omitempty"`
	HealthError string `json:"health_error,omitempty"`
	// Address is the public host:port where connectors reach this edge
	// itself, whatever DNS says. Connectors keep a tunnel to every edge
	// that has one.
	Address string `json:"address,omitempty"`
	// NoCertificates are hostnames it has no certificate for; nil from
	// edges that do not say. In lists, only those that another edge has.
	NoCertificates *[]string `json:"no_certificates,omitempty"`
	// Connectors counts the connectors with a tunnel to it. Waiting names
	// those in contact without one, at most 20 of WaitingCount.
	Connectors   int                `json:"connectors"`
	Waiting      []WaitingConnector `json:"waiting,omitempty"`
	WaitingCount int                `json:"waiting_count,omitempty"`
	// Ready says that visitors may be sent to it: it is in contact and up to
	// date, has the certificates, and every connector in contact is there.
	Ready bool `json:"ready"`
	AgentStatus
}

// WaitingConnector is a connector without a tunnel to an edge.
type WaitingConnector struct {
	Org  string `json:"org"`
	Site string `json:"site"`
	Name string `json:"name"`
	// Old says that it runs a version that knows only one edge.
	Old bool `json:"old,omitempty"`
}

// EdgeUpdate changes an edge's address.
type EdgeUpdate struct {
	Address string `json:"address"`
}

// EdgesDNS says which edges visitors reach. A name with the addresses of
// several edges leads to all of them.
type EdgesDNS struct {
	// Names are the records that must hold the address of every edge.
	Names []string `json:"names"`
	// API is the control plane's own name, if a record for all names covers
	// it: it needs a record of its own first, with only APIAddress, because
	// other edges do not run the API.
	API        string `json:"api,omitempty"`
	APIAddress string `json:"api_address,omitempty"`
	// APIExposed says that it leads to another edge now.
	APIExposed bool      `json:"api_exposed,omitempty"`
	Edges      []EdgeDNS `json:"edges"`
}

type EdgeDNS struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	// State is "in" when every name leads to it, "partly" or "out".
	State string `json:"state"`
}

// EdgeSettings are for an edge that shares the certificates of the control
// plane's own.
type EdgeSettings struct {
	Hostname  string `json:"hostname"`
	TLSMode   string `json:"tls_mode"` // of the control plane's edge
	ACMECA    string `json:"acme_ca,omitempty"`
	ACMEEmail string `json:"acme_email,omitempty"`
}

// StorageRequest is an edge using the shared certificate storage. Op is
// load, store, delete, exists, list, stat, lock or unlock. A lock lasts
// StorageLease, and asking for it again keeps it.
type StorageRequest struct {
	Op        string `json:"op"`
	Key       string `json:"key"`
	Value     []byte `json:"value,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

type StorageResponse struct {
	Found    bool      `json:"found"` // for lock: got it
	Value    []byte    `json:"value,omitempty"`
	Keys     []string  `json:"keys,omitempty"`
	Modified time.Time `json:"modified,omitzero"`
	Size     int64     `json:"size,omitempty"`
	Terminal bool      `json:"terminal,omitempty"`
}

// StorageLease is how long a lock outlives the edge that holds it.
const StorageLease = 90 * time.Second

// AgentStatus is what an edge or connector last reported about its config.
// ConfigVersion is the version it applied; ConfigCurrent says whether that
// is the control plane's latest. ConfigError is why it rejected a newer
// config. Agents from before reports existed leave all of it empty.
type AgentStatus struct {
	Version       string `json:"version,omitempty"`
	ConfigVersion *int64 `json:"config_version,omitempty"`
	ConfigCurrent bool   `json:"config_current"`
	ConfigError   string `json:"config_error,omitempty"`
}

// Resource is a published service: an HTTP hostname or a TCP port on the
// edges, forwarded to a target reachable from a site's connectors.
type Resource struct {
	ID                 string `json:"id,omitempty"`
	Org                string `json:"org,omitempty"`
	Name               string `json:"name"`            // fixed: policies refer to it
	Label              string `json:"label,omitempty"` // what people call it, instead of the name
	Type               string `json:"type"`            // http, tcp, udp
	Hostname           string `json:"hostname,omitempty"`
	ListenPort         int    `json:"listen_port,omitempty"`
	Site               string `json:"site"`
	Target             string `json:"target"`
	Scheme             string `json:"scheme,omitempty"` // http, https
	ServerName         string `json:"server_name,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	// Access is "sso" (sign in with the organization's identity provider;
	// the default) or "public". An HTTP resource has a Hostname either way.
	// A TCP resource with sso has a Hostname too, and clients reach it with
	// "st access tcp <hostname>" through the edges' HTTPS port; a public
	// TCP resource has a ListenPort on every edge instead. So does a UDP
	// resource, which is always public: UDP has no sign-in.
	Access string `json:"access,omitempty"`
	// With sso, these lists become the resource's built-in Cedar permit:
	// a user is let in if any list matches; all empty lets in every
	// signed-in user of the organization. See internal/policy.
	AllowEmails  []string `json:"allow_emails,omitempty"`
	AllowDomains []string `json:"allow_domains,omitempty"`
	AllowGroups  []string `json:"allow_groups,omitempty"`
	// AllowGuests are email addresses, or domains, of people without an
	// account at the organization's identity provider. They sign in with a
	// code sent to their address, and get into no resource that does not
	// list them, whatever the policies say.
	AllowGuests []string `json:"allow_guests,omitempty"`
	// PIN sets a new PIN: with access sso, whoever knows it gets into this
	// resource without an account, and into no other. It never comes back in
	// an answer; PINID tells that there is one. Send that ID back in an
	// update to keep the PIN, or neither to remove it.
	PIN   string `json:"pin,omitempty"`
	PINID string `json:"pin_id,omitempty"`
	// AllowServiceTokens are names of the organization's service tokens
	// that may also use the resource. Tokens are never let in by default:
	// only this list or a Cedar policy admits them.
	AllowServiceTokens []string `json:"allow_service_tokens,omitempty"`
	// PolicyOnly drops the built-in rule made from the allow lists: only
	// the organization's Cedar policies can let anyone in.
	PolicyOnly bool `json:"policy_only,omitempty"`
	// AllowIPs are the only client addresses or CIDRs let in; empty lets in
	// every address. With sso, people still sign in, and no policy can let
	// in another address.
	AllowIPs []string `json:"allow_ips,omitempty"`
	// RateLimit is how many requests a minute each visitor may make, or how
	// many connections to a TCP resource or new clients of a UDP one: 0 for DefaultRateLimit, -1 for no
	// limit. A visitor is a signed-in user, a service token or, without
	// either, an address. Each edge counts for itself.
	RateLimit int `json:"rate_limit,omitempty"`
	// ShareConnections sends the requests of all visitors to a web service
	// over the same connections, which costs a busy one less. A service that
	// remembers who signed in on a connection then mixes up its users.
	ShareConnections bool      `json:"share_connections,omitempty"`
	CreatedAt        time.Time `json:"created_at,omitzero"`
}

// DefaultRateLimit is far above what people do: 100 requests a second, all
// day, for each of them. MinRateLimit and MaxRateLimit bound what a resource
// can set.
const (
	DefaultRateLimit = 6000
	MinRateLimit     = 10
	MaxRateLimit     = 1000000
)

// Admin roles, from least to most. A viewer reads; an operator also changes
// sites, connectors, resources, domains and policies; an admin also manages
// identity providers, admins and API tokens.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

// RoleRank orders roles; 0 is not a role.
func RoleRank(role string) int {
	switch role {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleAdmin:
		return 3
	}
	return 0
}

// Admin is a person who administers the instance: provider staff (Org
// empty), who act in every organization, or a customer organization's
// admin. They sign in to the console with the matching identity provider;
// the first sign-in binds the account to the provider's subject.
type Admin struct {
	ID        string    `json:"id"`
	Org       string    `json:"org,omitempty"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	Name      string    `json:"name,omitempty"`
	Bound     bool      `json:"signed_in_before"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	LastLogin time.Time `json:"last_login,omitzero"`
	TourSeen  bool      `json:"-"`
}

// APIToken is a bearer token for the admin API. A personal token (Admin
// set) acts as that admin; otherwise it has its own scope and role.
type APIToken struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Org       string    `json:"org,omitempty"`
	Role      string    `json:"role,omitempty"`
	Admin     string    `json:"admin,omitempty"` // email of the owner, for personal tokens
	Token     string    `json:"token,omitempty"` // only when created
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	TTL       string    `json:"ttl,omitempty"` // on create, a Go duration such as 720h
	CreatedAt time.Time `json:"created_at,omitzero"`
	LastUsed  time.Time `json:"last_used,omitzero"`
}

// ServiceToken lets a script or machine use an organization's SSO
// resources without signing in: it sends the token in the
// X-St-Service-Token header or as "Authorization: Bearer sts_...". A token
// gets access only through a resource's allow_service_tokens or a Cedar
// policy naming ServiceToken::"<name>".
type ServiceToken struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Org       string    `json:"org,omitempty"`
	Token     string    `json:"token,omitempty"` // only when created
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	TTL       string    `json:"ttl,omitempty"` // on create, a Go duration such as 2160h; empty never expires
	CreatedAt time.Time `json:"created_at,omitzero"`
	LastUsed  time.Time `json:"last_used,omitzero"`
}

// EdgeServiceToken is a service token as edges see it: the SHA-256 of the
// secret, never the secret.
type EdgeServiceToken struct {
	ID        string    `json:"id"`
	Org       string    `json:"org"`
	Name      string    `json:"name"`
	Hash      string    `json:"hash"` // hex SHA-256 of the token
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// ServiceTokenUse is an edge reporting when a token was last used.
type ServiceTokenUse struct {
	Org  string    `json:"org"`
	Name string    `json:"name"`
	Time time.Time `json:"time"`
}

// ServiceTokensUsed is a batch of uses, sent by edges about once a minute.
type ServiceTokensUsed struct {
	Used []ServiceTokenUse `json:"used"`
}

// Whoami describes the caller of the admin API.
type Whoami struct {
	// Tour says to show the tour: this is the admin's first time here.
	Tour bool `json:"tour,omitempty"`
	// Address is where this request came from, to fill in as an allowed
	// address: an IPv4 address, or an IPv6 /64, as devices change theirs.
	Address string `json:"address,omitempty"`
	Actor   string `json:"actor"`
	Kind    string `json:"kind"` // "admin" or "token"
	Org     string `json:"org,omitempty"`
	Role    string `json:"role"`
	Email   string `json:"email,omitempty"`
	Name    string `json:"name,omitempty"`
}

// Settings are the server facts an admin needs to set things up: the
// redirect URIs to register at identity providers and the address agents
// enroll against.
type Settings struct {
	AuthURL            string `json:"auth_url,omitempty"`
	ConsoleURL         string `json:"console_url,omitempty"`
	RedirectURI        string `json:"redirect_uri,omitempty"`         // sign-in to resources
	ConsoleRedirectURI string `json:"console_redirect_uri,omitempty"` // admin sign-in
	Server             string `json:"server,omitempty"`               // for enroll commands
	DefaultDomain      string `json:"default_domain,omitempty"`
	// EdgeHost is the name or address that customers' own domains point at.
	EdgeHost string `json:"edge_host,omitempty"`
	// AnyHostname says that hostnames need no verified domain.
	AnyHostname bool `json:"any_hostname,omitempty"`
	// Version is the control plane's, so the console can name the matching
	// image in a connector's docker command.
	Version string `json:"version,omitempty"`
	// Email says whether the server can send email, for email channels.
	Email bool `json:"email,omitempty"`
	// Instance is who uses this server, as answered during setup.
	Instance Instance `json:"instance"`
}

// Account types: who an instance is for. They only choose defaults and
// what the console shows, never what anyone may do.
const (
	AccountSolo    = "solo"
	AccountCompany = "company"
	AccountMSP     = "msp"
)

// Instance is who uses this server.
type Instance struct {
	Type string `json:"type"` // solo, company or msp
	Name string `json:"name,omitempty"`
	// Org is the provider's own organization.
	Org string `json:"org,omitempty"`
}

// UpdateInstance changes the instance's settings; nil leaves one as it is.
type UpdateInstance struct {
	Type      *string `json:"type,omitempty"`
	Name      *string `json:"name,omitempty"`
	Checklist *bool   `json:"checklist,omitempty"` // show the checklist
}

// ResetRequest takes the server back to its first start. Confirm is the
// console's hostname; KeepCopy keeps a copy of the database on the server.
type ResetRequest struct {
	Confirm  string `json:"confirm"`
	KeepCopy bool   `json:"keep_copy"`
}

// ResetResult says where to set the server up again once it is back, and
// the name of the copy in its data directory.
type ResetResult struct {
	SetupURL string `json:"setup_url"`
	Copy     string `json:"copy,omitempty"`
}

// ResourceCheck is what happened when the control plane's own edge reached
// for a resource's target through a connector.
type ResourceCheck struct {
	Result string `json:"result"`           // one of the Check constants
	Status int    `json:"status,omitempty"` // the HTTP status it answered with
	Detail string `json:"detail,omitempty"` // the error, as the connector or edge saw it
}

const (
	CheckOK           = "ok"
	CheckPending      = "pending"      // the connector does not know the target yet
	CheckNoConnector  = "no_connector" // no tunnel from the site to this edge
	CheckUnreachable  = "unreachable"  // the connector gets no connection to the target
	CheckTLS          = "tls"          // it connects, but the TLS handshake fails
	CheckNoAnswer     = "no_answer"    // it connects, but gets no HTTP answer
	CheckCertificate  = "certificate"  // the target's certificate is not trusted
	CheckWantsHTTPS   = "wants_https"
	CheckWantsHTTP    = "wants_http"
	CheckUDP          = "udp"           // the connector sends to it; UDP does not tell whether it answers
	CheckOldConnector = "old_connector" // the connector does not know UDP yet
	CheckUnavailable  = "unavailable"   // this control plane runs no edge
)

// Checklist is what exists of the first steps.
type Checklist struct {
	Network       bool `json:"network"`       // a connector had a tunnel
	App           bool `json:"app"`           // a resource exists
	User          bool `json:"user"`          // someone signed in to a resource
	Notifications bool `json:"notifications"` // a channel exists
	Staff         bool `json:"staff"`         // more than one staff admin
	Customer      bool `json:"customer"`      // more than one organization
	Dismissed     bool `json:"dismissed"`
}

// SetupState is where setup in the browser stands. Without a setup session
// only Needed is filled in.
type SetupState struct {
	Needed  bool `json:"needed"`
	Session bool `json:"session"`
	// Recover says the instance is set up already: the session only
	// repairs staff sign-in.
	Recover          bool              `json:"recover,omitempty"`
	Instance         Instance          `json:"instance"`
	IdentityProvider *IdentityProvider `json:"identity_provider,omitempty"`
	RedirectURIs     []string          `json:"redirect_uris"`
	DefaultDomain    string            `json:"default_domain,omitempty"`
}

// CLITokenRequest redeems a console sign-in for "st admin login".
type CLITokenRequest struct {
	Code     string `json:"code"`
	Verifier string `json:"verifier"`
}

// Domain is a DNS domain an organization uses for resource hostnames. It
// counts once a TXT record proves the organization controls it, and then
// covers the domain and every name under it.
type Domain struct {
	Name       string    `json:"name"`
	Org        string    `json:"org,omitempty"`
	Verified   bool      `json:"verified"`
	VerifiedAt time.Time `json:"verified_at,omitzero"`
	// LapsedAt is when a domain that was verified turned out to have lost
	// its TXT record. Resources under it are off until it is back.
	LapsedAt time.Time `json:"lapsed_at,omitzero"`
	// Token goes into the TXT record; TXTName and TXTValue spell it out.
	Token     string    `json:"-"`
	TXTName   string    `json:"txt_name,omitempty"`
	TXTValue  string    `json:"txt_value,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
}

// What DNS has for a name that should lead to the edge.
const (
	DNSOK        = "ok"
	DNSMissing   = "missing"   // no address
	DNSElsewhere = "elsewhere" // an address that is not the edge's
	DNSUnknown   = "unknown"   // it could not be looked up
)

// DomainDNS is what DNS has for a domain now.
type DomainDNS struct {
	// Proven says that the TXT record is there, or was when it was verified.
	Proven bool `json:"proven"`
	// Edge is where the edge is: the addresses that names must lead to.
	Edge []string `json:"edge,omitempty"`
	// Wildcard is about any name under the domain, Hosts about those that
	// resources use.
	Wildcard HostDNS   `json:"wildcard"`
	Hosts    []HostDNS `json:"hosts"`
}

// HostDNS is where one hostname leads.
type HostDNS struct {
	Hostname string   `json:"hostname"`
	Resource string   `json:"resource,omitempty"`
	State    string   `json:"state"`           // one of the DNS constants
	Found    []string `json:"found,omitempty"` // addresses that are not the edge's
	// Certificate says that the edge in the control plane has one for it.
	Certificate bool `json:"certificate"`
}

// Policy is an organization's Cedar policy document (one or more
// statements).
type Policy struct {
	Name        string    `json:"name"`
	Org         string    `json:"org,omitempty"`
	Description string    `json:"description,omitempty"`
	Text        string    `json:"text"`
	Disabled    bool      `json:"disabled,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitzero"`
	UpdatedAt   time.Time `json:"updated_at,omitzero"`
	// Error is set when a stored policy no longer validates, for example
	// after a schema change. While any enabled policy is invalid, edges deny
	// every request to the organization's SSO resources.
	Error string `json:"error,omitempty"`
}

// PolicyTemplate is a policy that the provider writes once and applies to
// all organizations, new ones too, or to those in Orgs. It can only forbid.
type PolicyTemplate struct {
	Name  string `json:"name"`
	Label string `json:"label,omitempty"` // what people call it
	// Description says to the organizations what it is for.
	Description string `json:"description,omitempty"`
	// Kind is "cedar", the default, with the policy in Text, or a
	// ready-made one, for which the server writes Text: "no_guests" keeps
	// out guests and PINs, "addresses" everyone who is not at AllowIPs.
	Kind     string   `json:"kind"`
	AllowIPs []string `json:"allow_ips,omitempty"`
	// OfficeIPs also lets in from each organization's own office addresses.
	// Text is then empty, because it differs per organization, and the
	// template does not apply to one without any.
	OfficeIPs bool      `json:"office_ips,omitempty"`
	Text      string    `json:"text"`
	Disabled  bool      `json:"disabled,omitempty"`
	AllOrgs   bool      `json:"all_orgs,omitempty"`
	Orgs      []string  `json:"orgs,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	// Error is set when a stored template no longer validates; see Policy.
	Error string `json:"error,omitempty"`
	// Missing is set in an organization's own list when the template does
	// not apply, because the organization has no office addresses.
	Missing bool `json:"missing,omitempty"`
}

// PolicyTest asks how a request would be decided, without making it.
type PolicyTest struct {
	Resource string   `json:"resource"`
	Email    string   `json:"email,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	// ServiceToken, if set, tests a request with this service token
	// instead of a user; Email, Groups and Name are then ignored.
	ServiceToken string `json:"service_token,omitempty"`
	Name         string `json:"name,omitempty"`
	Guest        bool   `json:"guest,omitempty"` // Email signs in as a guest
	Method       string `json:"method,omitempty"`
	Path         string `json:"path,omitempty"`
	IP           string `json:"ip,omitempty"`
	Time         string `json:"time,omitempty"` // RFC 3339; default now
	// WithPolicies are drafts evaluated as if saved, replacing saved
	// policies of the same name.
	WithPolicies []Policy `json:"with_policies,omitempty"`
	// WithTemplate is the same for a policy template, evaluated as if it
	// were on and applied to this organization.
	WithTemplate *PolicyTemplate `json:"with_template,omitempty"`
}

type PolicyTestResult struct {
	Allowed  bool     `json:"allowed"`
	Policies []string `json:"policies"`
	Errors   []string `json:"errors,omitempty"`
}

// IdentityProvider is an organization's OIDC provider. ClientSecret is
// write-only: reads return SecretSet instead.
type IdentityProvider struct {
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"`
	SecretSet    bool     `json:"client_secret_set,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	GroupsClaim  string   `json:"groups_claim,omitempty"`
	RedirectURI  string   `json:"redirect_uri,omitempty"` // to register at the provider
	// ConsoleRedirectURI is also to register, for admins who sign in to
	// the console with this provider.
	ConsoleRedirectURI string `json:"console_redirect_uri,omitempty"`
	// SecretExpires is when the client secret expires (YYYY-MM-DD), as
	// the admin read it at the provider; OIDC does not tell. An alert
	// opens 30 days before.
	SecretExpires string `json:"secret_expires,omitempty"`
	// Staff says these are the provider's own settings, which the
	// organization uses because it has none itself.
	Staff     bool      `json:"staff,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
}

type User struct {
	ID        string    `json:"id"`
	Guest     bool      `json:"guest,omitempty"`   // signs in with a code by email, or a PIN
	PINFor    string    `json:"pin_for,omitempty"` // stands for everyone who used the PIN of this resource
	Org       string    `json:"org"`
	Subject   string    `json:"subject"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Groups    []string  `json:"groups"`
	CreatedAt time.Time `json:"created_at"`
	LastLogin time.Time `json:"last_login"`
}

// EnrollmentToken is returned once, when created; only its hash is stored.
type EnrollmentToken struct {
	Token     string    `json:"token"`
	Kind      string    `json:"kind"` // connector, edge
	Org       string    `json:"org,omitempty"`
	Site      string    `json:"site,omitempty"`
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expires_at"`
	// CAPin is the SHA-256 of the control plane's CA certificate. The
	// enrolling agent checks the control plane against it on first contact.
	CAPin string `json:"ca_sha256"`
	// Server is the control plane's API address, for the enroll command.
	Server string `json:"server,omitempty"`
	// Address is where connectors will reach a new edge.
	Address string `json:"address,omitempty"`
	// Ports are what an edge's server must let through for public TCP and UDP
	// services, such as 2222/tcp, besides 80 and 443.
	Ports []string `json:"ports,omitempty"`
}

type CreateEnrollmentToken struct {
	Name string `json:"name"`
	// Address is the public address of a new edge's server.
	Address string `json:"address,omitempty"`
}

type AuditEvent struct {
	ID     int64     `json:"id"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Org    string    `json:"org,omitempty"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail,omitempty"`
}

// AccessEvent is someone using a resource, or trying to: the same thing in
// the same minute is one event, Count times.
type AccessEvent struct {
	ID       int64     `json:"id,omitempty"`
	Time     time.Time `json:"time"`  // the first
	Until    time.Time `json:"until"` // the last
	Org      string    `json:"org,omitempty"`
	Resource string    `json:"resource"`
	Who      string    `json:"who,omitempty"` // empty without sign-in
	Client   string    `json:"client,omitempty"`
	Outcome  string    `json:"outcome"`          // one of the Access constants
	Reason   string    `json:"reason,omitempty"` // why it was refused or failed
	Status   int       `json:"status,omitempty"` // the HTTP status, of the first
	Method   string    `json:"method,omitempty"`
	Path     string    `json:"path,omitempty"` // of the first, without the query
	Count    int       `json:"count"`
	Millis   int64     `json:"ms"` // the slowest
}

const (
	AccessOpened  = "opened"  // let through; Status is the app's answer
	AccessRefused = "refused" // by the access rules
	AccessFailed  = "failed"  // allowed, but the resource did not answer
)

// MaxAccessText bounds an AccessEvent's path and reason.
const MaxAccessText = 300

// AccessLog is a batch of events from an edge.
type AccessLog struct {
	Events []AccessEvent `json:"events"`
}

type Error struct {
	Error string `json:"error"`
}

// --- Machine API ---

// EnrollRequest trades a one-time token and a certificate request for a
// client certificate.
type EnrollRequest struct {
	Token string `json:"token"`
	CSR   string `json:"csr"` // PEM
}

type EnrollResponse struct {
	Certificate string    `json:"certificate"` // PEM
	NotAfter    time.Time `json:"not_after"`
	CA          string    `json:"ca"`          // PEM, verifies the edge and control plane
	SigningKey  string    `json:"signing_key"` // base64 Ed25519 public key for signed configs
	Kind        string    `json:"kind"`
	Org         string    `json:"org,omitempty"`
	Site        string    `json:"site,omitempty"`
	Name        string    `json:"name"`
	// EdgeAddress is the host:port connectors dial.
	EdgeAddress string `json:"edge_address,omitempty"`
}

// RenewRequest is sent over mutual TLS with the current certificate.
type RenewRequest struct {
	CSR string `json:"csr"`
}

type RenewResponse struct {
	Certificate string    `json:"certificate"`
	NotAfter    time.Time `json:"not_after"`
}

// EdgeConfig is the full config snapshot an edge serves from.
type EdgeConfig struct {
	Version int64      `json:"version"`
	Routes  []Resource `json:"routes"`
	// UDPRoutes are the UDP resources. They are apart because edges before
	// v0.1.13 refuse a config with a type they do not know, and ignore a
	// field they do not know.
	UDPRoutes []Resource `json:"udp_routes,omitempty"`
	// RevokedSerials are hex serials of unexpired client certificates whose
	// connector or edge was revoked. Edges refuse and drop their tunnels.
	RevokedSerials []string `json:"revoked_serials"`
	// AuthURL is the public base URL of the login host, served by edges.
	AuthURL string `json:"auth_url,omitempty"`
	// RevokedSessions are IDs of unexpired sessions that were signed out or
	// revoked; edges refuse their cookies.
	RevokedSessions []string `json:"revoked_sessions"`
	// IdentityKeys sign X-ST-Identity tokens, one per organization.
	IdentityKeys []IdentityKey `json:"identity_keys"`
	// ConsoleURL is the admin console, served like the login host.
	ConsoleURL string `json:"console_url,omitempty"`
	// Policies are every organization's enabled Cedar policies.
	Policies []Policy `json:"policies"`
	// ServiceTokens are every organization's unexpired service tokens.
	ServiceTokens []EdgeServiceToken `json:"service_tokens"`
}

// IdentityKey is an organization's ES256 signing key (PKCS#8 PEM).
type IdentityKey struct {
	Org        string `json:"org"`
	Kid        string `json:"kid"`
	PrivateKey string `json:"private_key"`
}

// RedeemRequest is an edge trading a one-time login code for a session
// cookie on host.
type RedeemRequest struct {
	Code string `json:"code"`
	Host string `json:"host"`
	// Verifier is the PKCE verifier of a code issued to "st access login";
	// browser codes have none.
	Verifier string `json:"verifier,omitempty"`
}

type RedeemResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	// Clean says that the user was signed out everywhere before, so the edge
	// has the browser forget what the app left in it.
	Clean bool `json:"clean,omitempty"`
}

// SignOutRequest ends the session a cookie belongs to.
type SignOutRequest struct {
	Token string `json:"token"`
}

// GuestSubject starts the subject of every guest, and of nobody else.
const GuestSubject = "guest:"

// PINVisitor is the name of the user that stands for whoever used a PIN.
const PINVisitor = "PIN visitor"

// PINSubject is the subject of whoever used the PIN of a resource.
func PINSubject(resource, pinID string) string { return GuestSubject + "pin:" + resource + ":" + pinID }

// PINResource is the resource in a PINSubject, or "" for anyone else. No
// email address of a guest has a colon.
func PINResource(subject string) string {
	rest, ok := strings.CutPrefix(subject, GuestSubject+"pin:")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, ":")
	return name
}

// Session token kinds.
const (
	SessionApp     = "app"     // cookie on one app hostname
	SessionGuest   = "guest"   // SessionApp of a guest: edges that do not know guests refuse it
	SessionCentral = "central" // cookie on the login host
	SessionAgain   = "again"   // not a session: says when this browser's user last had to sign in again
)

// SessionClaims are carried in session cookies, signed by the control plane.
type SessionClaims struct {
	SID     string   `json:"sid"`
	Kind    string   `json:"kind"`
	Org     string   `json:"org"`
	Host    string   `json:"host,omitempty"`
	User    string   `json:"user"`
	Subject string   `json:"sub"`
	Email   string   `json:"email,omitempty"`
	Name    string   `json:"name,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Expires int64    `json:"exp"`
	At      int64    `json:"at,omitempty"` // of SessionAgain, in milliseconds
}

// The session signature covers this prefix too, so a session token and a
// signed allowlist (same key) can never stand in for each other.
const sessionContext = "securetunnel-session-v1\x00"

// SignSession makes a session token: "st1." + payload + "." + signature.
func SignSession(key ed25519.PrivateKey, c SessionClaims) string {
	b, _ := json.Marshal(c)
	sig := ed25519.Sign(key, append([]byte(sessionContext), b...))
	return "st1." + base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// VerifySession checks a session token's signature and expiry.
func VerifySession(pub ed25519.PublicKey, token string) (SessionClaims, error) {
	var c SessionClaims
	rest, ok := strings.CutPrefix(token, "st1.")
	if !ok {
		return c, errors.New("session: unknown format")
	}
	p, s, ok := strings.Cut(rest, ".")
	if !ok {
		return c, errors.New("session: malformed")
	}
	b, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return c, errors.New("session: malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return c, errors.New("session: malformed")
	}
	if !ed25519.Verify(pub, append([]byte(sessionContext), b...), sig) {
		return c, errors.New("session: bad signature")
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, errors.New("session: malformed")
	}
	if time.Now().Unix() >= c.Expires {
		return c, errors.New("session: expired")
	}
	return c, nil
}

// Allowlist is what a connector may dial. It is signed by the control plane
// so neither an edge nor the network can widen it.
type Allowlist struct {
	Version int64    `json:"version"`
	Org     string   `json:"org"`
	Site    string   `json:"site"`
	Targets []string `json:"targets"`
	// Edges are the edges to keep a tunnel to. Empty means the one that the
	// connector learned when it enrolled. Connectors before v0.1.19 ignore it.
	Edges    []ConnectorEdge `json:"edges,omitempty"`
	IssuedAt time.Time       `json:"issued_at"`
}

// ConnectorEdge is an edge as connectors see it.
type ConnectorEdge struct {
	Name       string `json:"name"`
	Address    string `json:"address"`     // host:port
	ServerName string `json:"server_name"` // on its certificate
}

// BuiltinEdge is the name of the edge in the control plane process. No
// enrolled edge may take it.
const BuiltinEdge = "built-in"

// SignedAllowlist carries the exact signed bytes and the signature.
type SignedAllowlist struct {
	Payload   string `json:"payload"`   // base64 of the Allowlist JSON
	Signature string `json:"signature"` // base64 Ed25519 signature over the decoded payload
}

// SignAllowlist signs a.
func SignAllowlist(key ed25519.PrivateKey, a Allowlist) (SignedAllowlist, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return SignedAllowlist{}, err
	}
	return SignedAllowlist{
		Payload:   base64.StdEncoding.EncodeToString(b),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, b)),
	}, nil
}

// Verify checks the signature and returns the allowlist.
func (s SignedAllowlist) Verify(pub ed25519.PublicKey) (Allowlist, error) {
	b, err := base64.StdEncoding.DecodeString(s.Payload)
	if err != nil {
		return Allowlist{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return Allowlist{}, err
	}
	if !ed25519.Verify(pub, b, sig) {
		return Allowlist{}, errors.New("allowlist signature is invalid")
	}
	var a Allowlist
	if err := json.Unmarshal(b, &a); err != nil {
		return Allowlist{}, err
	}
	return a, nil
}

// OrgContents counts what an organization holds: the console shows it
// before the organization is deleted.
type OrgContents struct {
	Sites      int `json:"sites"`
	Connectors int `json:"connectors"` // active ones
	Resources  int `json:"resources"`
	Users      int `json:"users"`
	Admins     int `json:"admins"`
}

func (c OrgContents) String() string {
	return fmt.Sprintf("%d sites, %d connectors, %d resources, %d users, %d admins", c.Sites, c.Connectors, c.Resources, c.Users, c.Admins)
}

// Alert kinds.
const (
	AlertConnectorOffline  = "connector.offline"
	AlertConnectorNoTunnel = "connector.no_tunnel"
	AlertEdgeOffline       = "edge.offline"
	AlertConfigRejected    = "config.rejected"
	AlertCertExpiring      = "certificate.expiring"
	AlertSecretExpiring    = "secret.expiring"
	AlertDomainLapsed      = "domain.lapsed"
)

// AlertKinds are every kind, in the order the console offers them.
var AlertKinds = []string{AlertConnectorOffline, AlertConnectorNoTunnel, AlertEdgeOffline, AlertConfigRejected, AlertCertExpiring, AlertSecretExpiring, AlertDomainLapsed}

// Alert is something wrong that the control plane noticed. It is open until
// ResolvedAt. Org is empty for the provider's own: edges and staff sign-in.
type Alert struct {
	ID      int64  `json:"id"`
	Org     string `json:"org,omitempty"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Label   string `json:"label"`
	Detail  string `json:"detail,omitempty"`
	// Link is the console page about it, such as /orgs/acme/sites.
	Link       string     `json:"link,omitempty"`
	OpenedAt   time.Time  `json:"opened_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
}

// Channel types.
const (
	ChannelTeams   = "teams"
	ChannelSlack   = "slack"
	ChannelWebhook = "webhook"
	ChannelEmail   = "email"
)

// Channel is where alerts go. Target is the webhook URL or the email
// addresses; it is only sent, never read back, apart from Hint. Secret is
// the signing key of a generic webhook, returned once when it is created.
type Channel struct {
	ID          string     `json:"id"`
	Org         string     `json:"org,omitempty"`
	Name        string     `json:"name"`
	Type        string     `json:"type"`
	Target      string     `json:"target,omitempty"`
	Hint        string     `json:"hint,omitempty"`
	Kinds       []string   `json:"kinds,omitempty"` // empty: every kind
	Secret      string     `json:"secret,omitempty"`
	LastOK      *time.Time `json:"last_ok,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// ChannelTest is the result of sending a test notification.
type ChannelTest struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}
