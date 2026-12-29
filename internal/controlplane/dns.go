package controlplane

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/notify"
)

// DNSResolver looks up what domains need; *net.Resolver is one.
type DNSResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// freshResolver asks a zone's own servers for TXT records. Someone who sets
// up a domain looks before the record is there, and other resolvers then
// remember for up to an hour that it is not.
type freshResolver struct{ *net.Resolver }

func (r freshResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	octx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, server := range r.zoneServers(octx, name) {
		own := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, server)
		}}
		fqdn := strings.TrimSuffix(name, ".") + "."
		recs, err := own.LookupTXT(octx, fqdn)
		if err == nil {
			return recs, nil
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			if alias, err := own.LookupCNAME(octx, fqdn); err != nil || strings.EqualFold(alias, fqdn) {
				return nil, dnsErr
			}
			break // an alias of a name in another zone
		}
	}
	// Outgoing DNS may be blocked.
	return r.Resolver.LookupTXT(ctx, name)
}

// zoneServers returns addresses of some name servers of the zone that name is
// in. Whoever owns the domain chooses them, so private ones are left out.
func (r freshResolver) zoneServers(ctx context.Context, name string) []string {
	for zone := name; ; {
		_, parent, ok := strings.Cut(zone, ".")
		if !ok || !strings.Contains(parent, ".") {
			return nil
		}
		zone = parent
		servers, err := r.LookupNS(ctx, zone+".")
		if err != nil || len(servers) == 0 {
			continue
		}
		var out []string
		for _, ns := range servers[:min(len(servers), 3)] {
			addrs, _ := r.LookupNetIP(ctx, "ip4", ns.Host)
			if i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return !notify.Blocked(a) }); i >= 0 {
				out = append(out, netip.AddrPortFrom(addrs[i].Unmap(), 53).String())
			}
		}
		return out[:min(len(out), 2)]
	}
}
