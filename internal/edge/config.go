package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/caddyserver/certmagic"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
)

// Config is the edge's YAML configuration. Routes can be listed statically,
// or pushed by the control plane with Edge.Apply.
type Config struct {
	// Hostname is the edge's own DNS name. Connectors dial it, and in ACME
	// mode it gets a certificate alongside the route hostnames.
	Hostname string `yaml:"hostname"`
	Listen   Listen `yaml:"listen"`
	TLS      TLS    `yaml:"tls"`
	// ConnectorCA is the PEM file of the CA that signs connector certificates.
	ConnectorCA string  `yaml:"connector_ca"`
	Routes      []Route `yaml:"routes"`

	// TrustedProxies are the addresses or CIDRs of load balancers and
	// proxies in front of the edge. Only they may set X-Forwarded-For or,
	// with ProxyProtocol, send a PROXY protocol header.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// ProxyProtocol makes connections from TrustedProxies start with a
	// PROXY protocol v1 or v2 header, on the HTTPS, HTTP and TCP resource
	// ports. Use it with L4 load balancers, which cannot add headers.
	ProxyProtocol bool `yaml:"proxy_protocol"`

	// SignInLimit is how many requests for signing in an address may make in
	// a minute: 0 for the default, -1 for no limit.
	SignInLimit int `yaml:"sign_in_limit"`

	// ConnectorCAPool replaces ConnectorCA when the edge runs inside the
	// control plane process.
	ConnectorCAPool *x509.CertPool `yaml:"-"`
	// GetCertificate serves certificates for tls.mode "internal", issued by
	// the control plane's CA: for development and tests.
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error) `yaml:"-"`

	// Auth handles sign-in for resources with access "sso": the control
	// plane itself for an embedded edge, a proxy to it for a remote edge.
	Auth AuthBackend `yaml:"-"`
	// SessionKey verifies session cookies (the control plane's public key).
	SessionKey ed25519.PublicKey `yaml:"-"`
	// TokenUseInterval is how often service token use is reported to the
	// control plane; 0 means once a minute.
	TokenUseInterval time.Duration `yaml:"-"`
	// AccessLogInterval is how often the access log is reported. Tests
	// shorten it.
	AccessLogInterval time.Duration `yaml:"-"`

	// CertStorage replaces the directory in TLS.ACME.Storage: it is shared
	// with the other edges.
	CertStorage certmagic.Storage `yaml:"-"`
	// SharedHostname is the name connectors expect of every edge, if it is
	// not Hostname.
	SharedHostname string `yaml:"-"`

	// StateDir, if set, is an enrolled edge's state directory: routes and
	// revocations come from the control plane, and connector_ca is not
	// needed. Written by "st edge enroll".
	StateDir string `yaml:"state_dir"`
}

// Listen holds the edge's listen addresses.
type Listen struct {
	// HTTPS serves browsers and the connector TCP fallback on one TCP port.
	HTTPS string `yaml:"https"`
	// QUIC is the UDP address for connector tunnels. Empty means the same port
	// as HTTPS; "off" disables QUIC.
	QUIC string `yaml:"quic"`
	// HTTP, if set, redirects to HTTPS and answers ACME HTTP-01 challenges.
	HTTP string `yaml:"http"`
	// TCPHost is the address TCP and UDP resources pushed by the control plane
	// listen on, with their own port. Empty means all interfaces.
	TCPHost string `yaml:"tcp_host"`
}

// TLS selects where the edge's server certificates come from.
type TLS struct {
	// Mode is "acme", "files" or "internal" (control plane CA; embedded
	// edges only).
	Mode     string `yaml:"mode"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	ACME     ACME   `yaml:"acme"`
}

// ACME configures automatic certificates.
type ACME struct {
	// Email is optional: for the CA to write about problems.
	Email string `yaml:"email"`
	// CA is the ACME directory URL. Empty means Let's Encrypt production.
	CA string `yaml:"ca"`
	// Storage is the directory for certificates and account keys.
	Storage string `yaml:"storage"`
	// Roots verify the CA's own server. Tests set it.
	Roots *x509.CertPool `yaml:"-"`
}

// Route publishes one target behind one site.
type Route struct {
	Name string `yaml:"name"`
	// Org owns the route and its site. Static configs use "default".
	Org string `yaml:"org"`
	// Type is "http" (matched by Hostname) or "tcp": public on its own
	// Listen port, or, with access sso (control plane only), matched by
	// Hostname on the HTTPS port and reached with "st access tcp". "udp"
	// is always public on its Listen port.
	Type     string `yaml:"type"`
	Hostname string `yaml:"hostname"`
	Listen   string `yaml:"listen"`
	// Site is the connector group that can reach Target.
	Site   string `yaml:"site"`
	Target string `yaml:"target"`
	// Scheme is how the edge talks HTTP to the target: "http" or "https".
	// With https, TLS runs inside the tunnel stream end to end to the target.
	Scheme             string `yaml:"scheme"`
	ServerName         string `yaml:"server_name"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	// Access is "public" or "sso" (control plane only).
	Access       string   `yaml:"access"`
	AllowEmails  []string `yaml:"allow_emails"`
	AllowDomains []string `yaml:"allow_domains"`
	AllowGroups  []string `yaml:"allow_groups"`
	PolicyOnly   bool     `yaml:"policy_only"`
	// AllowIPs, for public routes, are the only client addresses or CIDRs
	// let in; empty lets in everyone.
	AllowIPs  []string       `yaml:"allow_ips"`
	allowNets []netip.Prefix // parsed AllowIPs
	// RateLimit is how many requests a visitor may make in a minute: 0 for
	// the default, -1 for no limit. See api.Resource.
	RateLimit int `yaml:"rate_limit"`
	// ShareConnections sends the requests of all visitors to the target over
	// the same connections. That is only safe for an app that looks at a
	// cookie or token in every request.
	ShareConnections bool `yaml:"share_connections"`
}

// allows reports whether a client may use a public route.
func (r *Route) allows(ip netip.Addr) bool {
	if len(r.allowNets) == 0 {
		return true
	}
	ip = ip.Unmap()
	for _, p := range r.allowNets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AuthBackend is the control plane's sign-in service as an edge sees it.
type AuthBackend interface {
	// ServeAuth serves the login host.
	ServeAuth(http.ResponseWriter, *http.Request)
	// Redeem trades a one-time code for a session token on host. verifier
	// is the PKCE verifier of an "st access login" code, empty for browsers.
	Redeem(ctx context.Context, code, verifier, host string) (api.RedeemResponse, error)
	// SignOut ends the session a token belongs to.
	SignOut(ctx context.Context, token string) error
	// ServiceTokensUsed reports when service tokens were last used.
	ServiceTokensUsed(ctx context.Context, used []api.ServiceTokenUse) error
	// AccessLog reports who used which resource, and what was refused.
	AccessLog(ctx context.Context, events []api.AccessEvent) error
}

// LoadConfig reads and validates a YAML config file.
func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

// Validate checks the config and fills in defaults.
func (c *Config) Validate() error {
	if c.Listen.HTTPS == "" {
		c.Listen.HTTPS = ":443"
	}
	switch c.TLS.Mode {
	case "files":
		if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
			return errors.New("tls.mode files needs cert_file and key_file")
		}
	case "internal":
		if c.GetCertificate == nil {
			return errors.New("tls.mode internal is only for an edge embedded in the control plane")
		}
	case "acme":
		if c.TLS.ACME.Storage == "" {
			c.TLS.ACME.Storage = "data/certs"
		}
	default:
		return fmt.Errorf("tls.mode %q: want acme or files", c.TLS.Mode)
	}
	if _, err := parseTrusted(c.TrustedProxies); err != nil {
		return err
	}
	if c.ProxyProtocol && len(c.TrustedProxies) == 0 {
		return errors.New("proxy_protocol needs trusted_proxies: the load balancers allowed to send it")
	}
	if c.StateDir != "" {
		if len(c.Routes) > 0 || c.ConnectorCA != "" {
			return errors.New("with state_dir, routes and the connector CA come from the control plane: remove routes and connector_ca")
		}
		return nil
	}
	if c.ConnectorCA == "" && c.ConnectorCAPool == nil {
		return errors.New("connector_ca is required")
	}
	for _, r := range c.Routes {
		if r.Access == "sso" {
			return fmt.Errorf("route %s: access sso needs the control plane", r.Name)
		}
	}
	return validateRoutes(c.Routes)
}

func validateRoutes(routes []Route) error {
	names := map[string]bool{}
	hosts := map[string]bool{}
	for i := range routes {
		r := &routes[i]
		if r.Name == "" {
			return fmt.Errorf("route %d: name is required", i)
		}
		if r.Org == "" {
			r.Org = pki.DefaultOrg
		}
		if names[r.key()] {
			return fmt.Errorf("route %s: duplicate name", r.Name)
		}
		names[r.key()] = true
		if !pki.ValidName(r.Org) {
			return fmt.Errorf("route %s: org %q is not a valid name", r.Name, r.Org)
		}
		if !pki.ValidName(r.Site) {
			return fmt.Errorf("route %s: site %q is not a valid name", r.Name, r.Site)
		}
		if _, _, err := net.SplitHostPort(r.Target); err != nil {
			return fmt.Errorf("route %s: target %q: %w", r.Name, r.Target, err)
		}
		switch r.Type {
		case "", "http":
			r.Type = "http"
			r.Hostname = strings.ToLower(r.Hostname)
			if r.Hostname == "" {
				return fmt.Errorf("route %s: hostname is required", r.Name)
			}
			if hosts[r.Hostname] {
				return fmt.Errorf("route %s: hostname %s already used", r.Name, r.Hostname)
			}
			hosts[r.Hostname] = true
			switch r.Access {
			case "":
				r.Access = "public"
			case "public", "sso":
			default:
				return fmt.Errorf("route %s: access %q: want public or sso", r.Name, r.Access)
			}
			switch r.Scheme {
			case "":
				r.Scheme = "http"
			case "http", "https":
			default:
				return fmt.Errorf("route %s: scheme %q: want http or https", r.Name, r.Scheme)
			}
		case "tcp":
			switch r.Access {
			case "sso":
				r.Hostname = strings.ToLower(r.Hostname)
				if r.Hostname == "" || r.Listen != "" {
					return fmt.Errorf("route %s: tcp routes with access sso have a hostname and no listen address", r.Name)
				}
				if hosts[r.Hostname] {
					return fmt.Errorf("route %s: hostname %s already used", r.Name, r.Hostname)
				}
				hosts[r.Hostname] = true
			case "", "public":
				r.Access = "public"
				if r.Listen == "" {
					return fmt.Errorf("route %s: listen is required for public tcp routes", r.Name)
				}
				if r.Hostname != "" {
					return fmt.Errorf("route %s: public tcp routes have a listen address, not a hostname", r.Name)
				}
			default:
				return fmt.Errorf("route %s: access %q: want public or sso", r.Name, r.Access)
			}
		case "udp":
			if r.Access != "" && r.Access != "public" {
				return fmt.Errorf("route %s: udp routes have no sign-in: access must be public", r.Name)
			}
			r.Access = "public"
			if r.Listen == "" || r.Hostname != "" {
				return fmt.Errorf("route %s: udp routes have a listen address and no hostname", r.Name)
			}
		default:
			return fmt.Errorf("route %s: type %q: want http, tcp or udp", r.Name, r.Type)
		}
		r.allowNets = nil
		for _, a := range r.AllowIPs {
			p, err := parsePrefix(a)
			if err != nil {
				return fmt.Errorf("route %s: allow_ips: %q is not an address or CIDR", r.Name, a)
			}
			r.allowNets = append(r.allowNets, p)
		}
		if len(r.allowNets) > 0 && r.Access != "public" {
			return fmt.Errorf("route %s: allow_ips is for public routes", r.Name)
		}
	}
	return nil
}

// key identifies a route across config pushes.
func (r Route) key() string { return r.Org + "/" + r.Name }
