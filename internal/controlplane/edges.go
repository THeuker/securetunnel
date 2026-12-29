package controlplane

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/store"
)

// Several edges serve the same services, so that they stay reachable when
// one is down. DNS leads visitors to any of them, and every connector keeps a
// tunnel to each. Connectors do not go by that DNS name: they get the address
// of each edge, signed, with their allowlist.

// BuiltinEdgeName is how the edge in the control plane process is listed.
const BuiltinEdgeName = api.BuiltinEdge

const (
	// builtinAddressKey is where the built-in edge's own address is kept,
	// from the moment there is a second edge.
	builtinAddressKey = "edge_address"
	// inContact is how recently an agent must have been heard to count as
	// there. They poll about once a minute.
	inContact  = 2 * time.Minute
	waitingMax = 20
)

// builtinAddress is where connectors reach the control plane's edge itself,
// and whether that is known apart from the name for all edges.
func (s *Server) builtinAddress(ctx context.Context) (string, bool, error) {
	a, err := s.store.GetMeta(ctx, builtinAddressKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", false, err
	}
	if a == "" {
		return s.cfg.EdgeAddress, false, nil
	}
	return a, true, nil
}

// hasMainEdge says whether edge_address leads to an edge that is not in the
// list of enrolled edges with an address.
func (s *Server) hasMainEdge(edges []api.Edge) bool {
	return s.cfg.EmbeddedEdge || s.builtin.isRunning() ||
		slices.ContainsFunc(edges, func(e api.Edge) bool { return e.Status == "active" && e.Address == "" })
}

// connectorEdges lists the edges for connectors, or none while there is only
// the one they learned when they enrolled.
func (s *Server) connectorEdges(ctx context.Context) ([]api.ConnectorEdge, error) {
	edges, err := s.store.ListEdges(ctx)
	if err != nil {
		return nil, err
	}
	var out []api.ConnectorEdge
	for _, e := range edges {
		if e.Status == "active" && e.Address != "" {
			out = append(out, api.ConnectorEdge{Name: e.Name, Address: e.Address, ServerName: s.EdgeHostname()})
		}
	}
	if len(out) == 0 || !s.hasMainEdge(edges) {
		return out, nil
	}
	a, _, err := s.builtinAddress(ctx)
	return append([]api.ConnectorEdge{{Name: BuiltinEdgeName, Address: a, ServerName: s.EdgeHostname()}}, out...), err
}

// parseEdgeAddress completes an address someone typed to host:port.
func (s *Server) parseEdgeAddress(in string) (string, error) {
	in = strings.ToLower(strings.TrimSpace(in))
	port := "443"
	if _, p, err := net.SplitHostPort(s.cfg.EdgeAddress); err == nil {
		port = p
	}
	host := strings.Trim(in, "[]")
	if _, err := netip.ParseAddr(host); err != nil {
		if h, p, err := net.SplitHostPort(in); err == nil {
			host, port = h, p
		}
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.New("the port must be between 1 and 65535")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.IsUnspecified() || a.Zone() != "" {
			return "", errors.New("that is not an address connectors can reach")
		}
		return net.JoinHostPort(a.Unmap().String(), port), nil
	}
	if !validDomain(host, 2) {
		return "", errors.New("the address must be the server's public IP address, or a DNS name of its own")
	}
	return net.JoinHostPort(host, port), nil
}

func addressHost(hostport string) string { return hostOnly(hostport) }

// checkEdgeAddress refuses an address that leads to another edge.
func (s *Server) checkEdgeAddress(ctx context.Context, name, address string) error {
	mine, err := s.lookup(ctx, addressHost(address))
	if err != nil || len(mine) == 0 {
		return fmt.Errorf("%s has no address in DNS yet; enter the server's IP address", addressHost(address))
	}
	edges, err := s.store.ListEdges(ctx)
	if err != nil {
		return err
	}
	main, _, err := s.builtinAddress(ctx)
	if err != nil {
		return err
	}
	if s.hasMainEdge(edges) {
		edges = append(edges, api.Edge{Name: BuiltinEdgeName, Status: "active", Address: main})
	}
	_, port, _ := net.SplitHostPort(address)
	for _, e := range edges {
		if e.Name == name || e.Status != "active" || e.Address == "" {
			continue
		}
		if _, p, _ := net.SplitHostPort(e.Address); p != port {
			continue
		}
		other, err := s.lookup(ctx, addressHost(e.Address))
		if err == nil && slices.ContainsFunc(mine, func(a netip.Addr) bool { return slices.Contains(other, a) }) {
			return fmt.Errorf("%s leads to the edge %s; enter the public IP address of the other server", addressHost(address), e.Name)
		}
	}
	return nil
}

// settleBuiltinAddress notes the built-in edge's own address, before the name
// for all edges leads to others too.
func (s *Server) settleBuiltinAddress(ctx context.Context, other string) error {
	edges, err := s.store.ListEdges(ctx)
	if err != nil {
		return err
	}
	was, known, err := s.builtinAddress(ctx)
	if err != nil || !s.hasMainEdge(edges) {
		return err
	}
	inUse := slices.ContainsFunc(edges, func(e api.Edge) bool { return e.Status == "active" && e.Address != "" })
	if known && inUse {
		return nil
	}
	found, err := s.lookup(ctx, s.EdgeHostname())
	// Its name may lead to the new edge already, or still to a removed one.
	if known && slices.ContainsFunc(found, func(a netip.Addr) bool { return a.String() == addressHost(was) }) {
		return nil
	}
	if fresh, _ := s.lookup(ctx, addressHost(other)); len(found) > len(fresh) {
		found = slices.DeleteFunc(found, func(a netip.Addr) bool { return slices.Contains(fresh, a) })
	}
	if err != nil || len(found) == 0 {
		return fmt.Errorf("could not find the address of %s; set the address of the built-in edge first", s.EdgeHostname())
	}
	slices.SortStableFunc(found, func(a, b netip.Addr) int { return cmp.Compare(a.BitLen(), b.BitLen()) }) // IPv4 first
	_, port, err := net.SplitHostPort(s.cfg.EdgeAddress)
	if err != nil {
		port = "443"
	}
	return s.store.SetMeta(ctx, builtinAddressKey, net.JoinHostPort(found[0].String(), port))
}

func (s *Server) listEdges(w http.ResponseWriter, r *http.Request, _ string) {
	ctx := r.Context()
	list, err := s.store.ListEdges(ctx)
	if err != nil {
		storeErr(w, err, "edge")
		return
	}
	conns, err := s.store.ConnectorHealth(ctx)
	if err != nil {
		storeErr(w, err, "connector")
		return
	}
	cur := s.notify.current()
	for i := range list {
		markCurrent(&list[i].AgentStatus, cur)
	}
	if b, ok := s.builtin.status(ctx, cur); ok {
		if b.Address, _, err = s.builtinAddress(ctx); err != nil {
			storeErr(w, err, "edge")
			return
		}
		list = append([]api.Edge{b}, list...)
	}
	local := s.localEdge.Load()
	since := time.Now().Add(-inContact)
	for i := range list {
		e := &list[i]
		if e.NoCertificates != nil {
			// A name without a certificate anywhere is not this edge's doing:
			// its DNS record is missing, for example.
			hosts := slices.DeleteFunc(*e.NoCertificates, func(h string) bool { return local != nil && !(*local).HasCertificate(h) })
			e.NoCertificates = &hosts
		}
		if e.Status != "active" || e.Address == "" {
			continue
		}
		for _, c := range conns {
			t, reported := c.Edges[e.Name]
			switch {
			case c.LastSeen.Before(since):
			case t.N > 0, e.Builtin && c.Edges == nil && c.Tunnels != nil && *c.Tunnels > 0:
				e.Connectors++
			case e.Builtin && !reported && local != nil && (*local).Tunnels(c.Org, c.Site)[c.Name] > 0:
				e.Connectors++
			default:
				if e.WaitingCount++; len(e.Waiting) < waitingMax {
					e.Waiting = append(e.Waiting, api.WaitingConnector{Org: c.Org, Site: c.Site, Name: c.Name, Old: c.Edges == nil})
				}
			}
		}
		up := e.LastSeen != nil && e.LastSeen.After(since)
		if e.Builtin {
			up = e.Health == "healthy"
		}
		e.Ready = up && e.ConfigCurrent && e.WaitingCount == 0 && (e.Builtin || e.NoCertificates != nil && len(*e.NoCertificates) == 0)
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) createEdgeToken(w http.ResponseWriter, r *http.Request, actor string) {
	var in api.CreateEnrollmentToken
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !pki.ValidName(in.Name) {
		writeErr(w, http.StatusBadRequest, "edge name must be lowercase letters, digits and dashes")
		return
	}
	if in.Name == BuiltinEdgeName {
		writeErr(w, http.StatusBadRequest, "edge name "+BuiltinEdgeName+" is the control plane's own edge; pick another")
		return
	}
	ctx := r.Context()
	if in.Address != "" {
		a, err := s.parseEdgeAddress(in.Address)
		if err == nil {
			err = s.settleBuiltinAddress(ctx, a)
		}
		if err == nil {
			err = s.checkEdgeAddress(ctx, in.Name, a)
		}
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		in.Address = a
	}
	tok, err := s.store.CreateEnrollmentToken(ctx, pki.KindEdge, nil, nil, in.Name, in.Address, s.cfg.TokenLifetime)
	if err != nil {
		storeErr(w, err, "token")
		return
	}
	tok.CAPin, tok.Address = s.CAPin(), in.Address
	tok.Server = s.apiURL()
	if tok.Ports, err = s.publicPorts(ctx); err != nil {
		storeErr(w, err, "resource")
		return
	}
	s.audit(ctx, actor, "", "edge.token.create", in.Name, strings.TrimSpace(in.Address+" expires "+tok.ExpiresAt.Format(time.RFC3339)))
	writeJSON(w, http.StatusCreated, tok)
}

// publicPorts are the ports of public TCP and UDP services, which every edge
// opens: 2222/tcp, 51820/udp.
func (s *Server) publicPorts(ctx context.Context) ([]string, error) {
	all, err := s.store.AllResources(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range all {
		if r.ListenPort != 0 {
			out = append(out, fmt.Sprintf("%d/%s", r.ListenPort, r.Type))
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func (s *Server) updateEdge(w http.ResponseWriter, r *http.Request, actor string) {
	var in api.EdgeUpdate
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, name := r.Context(), r.PathValue("name")
	a, err := s.parseEdgeAddress(in.Address)
	if err == nil && name != BuiltinEdgeName {
		err = s.settleBuiltinAddress(ctx, a)
	}
	if err == nil {
		err = s.checkEdgeAddress(ctx, name, a)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if name == BuiltinEdgeName {
		if !s.cfg.EmbeddedEdge && !s.builtin.isRunning() {
			writeErr(w, http.StatusNotFound, "edge not found")
			return
		}
		err = s.store.SetMeta(ctx, builtinAddressKey, a)
	} else {
		err = s.store.SetEdgeAddress(ctx, name, a)
	}
	if err != nil {
		storeErr(w, err, "edge")
		return
	}
	s.audit(ctx, actor, "", "edge.address", name, a)
	s.changed(ctx)
	w.WriteHeader(http.StatusNoContent)
}

// edgesDNS answers GET /v1/edges/dns: which edges DNS leads visitors to.
func (s *Server) edgesDNS(w http.ResponseWriter, r *http.Request, _ string) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	edges, err := s.store.ListEdges(ctx)
	if err != nil {
		storeErr(w, err, "edge")
		return
	}
	edges = slices.DeleteFunc(edges, func(e api.Edge) bool { return e.Status != "active" || e.Address == "" })
	main, _, err := s.builtinAddress(ctx)
	if err != nil {
		storeErr(w, err, "edge")
		return
	}
	if s.cfg.EmbeddedEdge || s.builtin.isRunning() {
		edges = append([]api.Edge{{Name: BuiltinEdgeName, Address: main}}, edges...)
	}

	type answer struct {
		found []netip.Addr
		err   error
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	wildcard := ""
	if s.cfg.DefaultDomain != "" {
		wildcard = "st-check-" + hex.EncodeToString(b) + "." + s.cfg.DefaultDomain
	}
	own := []string{strings.ToLower(s.EdgeHostname())}
	for _, raw := range []string{s.cfg.AuthURL, s.cfg.ConsoleURL} {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			own = append(own, strings.ToLower(u.Hostname()))
		}
	}
	apiHost := ""
	if len(s.cfg.Hostnames) > 0 {
		apiHost = strings.ToLower(s.cfg.Hostnames[0])
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	got := map[string]answer{}
	ask := slices.Concat(own, []string{wildcard, apiHost})
	for _, e := range edges {
		ask = append(ask, addressHost(e.Address))
	}
	slices.Sort(ask)
	for _, h := range slices.Compact(ask) {
		if h == "" {
			continue
		}
		wg.Go(func() {
			found, err := s.lookup(ctx, h)
			mu.Lock()
			defer mu.Unlock()
			got[h] = answer{found, err}
		})
	}
	wg.Wait()

	out := api.EdgesDNS{Names: []string{}, Edges: []api.EdgeDNS{}}
	var lead []answer
	if wildcard != "" && len(got[wildcard].found) > 0 {
		out.Names, lead = append(out.Names, "*."+s.cfg.DefaultDomain), append(lead, got[wildcard])
	}
	for _, h := range own {
		covered := len(lead) > 0 && wildcard != "" && under(h, s.cfg.DefaultDomain) && slices.Equal(got[h].found, got[wildcard].found)
		if !covered && !slices.Contains(out.Names, h) {
			out.Names, lead = append(out.Names, h), append(lead, got[h])
		}
	}
	for _, e := range edges {
		d := api.EdgeDNS{Name: e.Name, Addresses: []string{}, State: "out"}
		at := got[addressHost(e.Address)].found
		for _, a := range at {
			d.Addresses = append(d.Addresses, a.String())
		}
		n := 0
		for _, l := range lead {
			if slices.ContainsFunc(at, func(a netip.Addr) bool { return slices.Contains(l.found, a) }) {
				n++
			}
		}
		if n > 0 {
			d.State = "partly"
			if n == len(lead) {
				d.State = "in"
			}
		}
		if e.Name != BuiltinEdgeName && slices.ContainsFunc(at, func(a netip.Addr) bool { return slices.Contains(got[apiHost].found, a) }) {
			out.APIExposed = true
		}
		out.Edges = append(out.Edges, d)
	}
	// The API is on one server, so a record for all names must not lead it to
	// another edge. An address needs no record.
	if s.cfg.DefaultDomain != "" && under(apiHost, s.cfg.DefaultDomain) || out.APIExposed {
		out.API, out.APIAddress = apiHost, addressHost(main)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) edgeSettings(w http.ResponseWriter, _ *http.Request, m machine) {
	if m.id.Kind != pki.KindEdge {
		writeErr(w, http.StatusForbidden, "edges only")
		return
	}
	out := s.cfg.EdgeSettings
	if out.Hostname == "" {
		out.Hostname = s.EdgeHostname()
	}
	if out.TLSMode == "" {
		out.TLSMode = "acme"
	}
	writeJSON(w, http.StatusOK, out)
}
