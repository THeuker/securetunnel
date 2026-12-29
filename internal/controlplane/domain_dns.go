package controlplane

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// A verified domain does nothing until its names lead to the edge. This says
// whether they do, and what is in DNS instead.

// domainDNS answers GET .../domains/{name}/dns.
func (s *Server) domainDNS(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	d, err := s.store.GetDomain(r.Context(), o, r.PathValue("name"))
	if err != nil {
		storeErr(w, err, "domain")
		return
	}
	d = withTXT(d)
	resources, err := s.store.ListResources(r.Context(), o)
	if err != nil {
		storeErr(w, err, "resource")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out := api.DomainDNS{Proven: d.Verified, Hosts: []api.HostDNS{}}
	edge, edgeErr := s.edgeAddresses(ctx)
	for _, a := range edge {
		out.Edge = append(out.Edge, a.String())
	}
	look := func(host string) api.HostDNS {
		h := api.HostDNS{Hostname: host, State: api.DNSUnknown}
		if edgeErr != nil || len(edge) == 0 {
			return h
		}
		found, err := s.lookup(ctx, host)
		switch {
		case err != nil:
		case len(found) == 0:
			h.State = api.DNSMissing
		default:
			h.State = api.DNSOK
			for _, a := range found {
				if !slices.Contains(edge, a) {
					h.State = api.DNSElsewhere
					h.Found = append(h.Found, a.String())
				}
			}
		}
		return h
	}

	for _, res := range resources {
		if res.Hostname != "" && under(res.Hostname, d.Name) && len(out.Hosts) < 50 {
			out.Hosts = append(out.Hosts, api.HostDNS{Resource: res.Name, Hostname: res.Hostname})
		}
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	do := func(f func()) {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			f()
		})
	}
	if !d.Verified {
		do(func() {
			out.Proven = s.proveDomain(ctx, d) == nil
		})
	}
	// A name nobody asked for before: resolvers remember for a while that a
	// name was not there.
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	do(func() { out.Wildcard = look("st-check-" + hex.EncodeToString(b) + "." + d.Name) })
	for i := range out.Hosts {
		h := &out.Hosts[i]
		do(func() {
			got := look(h.Hostname)
			h.State, h.Found = got.State, got.Found
		})
	}
	wg.Wait()
	out.Wildcard.Hostname = "*." + d.Name
	local := s.localEdge.Load()
	for i := range out.Hosts {
		h := &out.Hosts[i]
		if h.State == api.DNSMissing && out.Wildcard.State == api.DNSOK && h.Hostname != d.Name {
			h.State = api.DNSOK // remembered from before the wildcard record
		}
		if h.State == api.DNSOK {
			h.Certificate = local == nil || (*local).EnsureCertificate(h.Hostname)
		}
	}
	slices.SortFunc(out.Hosts, func(a, b api.HostDNS) int { return cmp.Compare(a.Hostname, b.Hostname) })
	writeJSON(w, http.StatusOK, out)
}

// edgeAddresses are the addresses of all edges.
func (s *Server) edgeAddresses(ctx context.Context) ([]netip.Addr, error) {
	out, err := s.lookup(ctx, s.EdgeHostname())
	if err != nil {
		return nil, err
	}
	edges, err := s.connectorEdges(ctx)
	if err != nil {
		return nil, err
	}
	for _, e := range edges {
		more, _ := s.lookup(ctx, addressHost(e.Address))
		out = append(out, more...)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out), nil
}

// lookup returns a host's addresses, none if it has none.
func (s *Server) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	addrs, err := s.cfg.Resolver.LookupNetIP(ctx, "ip", host+".")
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return slices.Compact(addrs), nil
}
