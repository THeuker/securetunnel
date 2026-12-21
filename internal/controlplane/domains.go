package controlplane

import (
	"context"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// Domain verification: before an organization can put resources under a
// domain (and the edge gets TLS certificates for them), it proves it
// controls the domain with a TXT record:
//
//	_securetunnel-challenge.<domain>  TXT  "securetunnel-domain-verification=<token>"
//
// A verified domain covers itself and every name under it. No two
// organizations can hold overlapping verified domains. Names under
// <org>.<default_domain> need no verification.

const (
	txtPrefix = "_securetunnel-challenge."
	txtValue  = "securetunnel-domain-verification="
)

var labelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validDomain checks a lowercase DNS name with at least minLabels labels.
func validDomain(s string, minLabels int) bool {
	if len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < minLabels {
		return false
	}
	for _, l := range labels {
		if !labelPattern.MatchString(l) {
			return false
		}
	}
	return true
}

// under reports whether host is domain or a name below it.
func under(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func withTXT(d api.Domain) api.Domain {
	d.TXTName = txtPrefix + d.Name
	d.TXTValue = txtValue + d.Token
	return d
}

// hostnameAllowed reports why org may not use host, or "" if it may.
func (s *Server) hostnameAllowed(ctx context.Context, org api.Organization, host string) (string, error) {
	if s.cfg.AllowUnverifiedHostnames {
		return "", nil
	}
	if s.cfg.DefaultDomain != "" && under(host, org.Slug+"."+s.cfg.DefaultDomain) {
		return "", nil
	}
	domains, err := s.store.ListDomains(ctx, org)
	if err != nil {
		return "", err
	}
	for _, d := range domains {
		if d.Verified && under(host, d.Name) {
			return "", nil
		}
	}
	msg := "hostname " + host + " is not under a verified domain of organization " + org.Slug +
		": add and verify its domain with POST /v1/orgs/" + org.Slug + "/domains"
	if s.cfg.DefaultDomain != "" {
		msg += ", or use a name under " + org.Slug + "." + s.cfg.DefaultDomain
	}
	return msg, nil
}

func (s *Server) listDomains(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListDomains(r.Context(), o)
	if err != nil {
		storeErr(w, err, "domain")
		return
	}
	for i := range list {
		list[i] = withTXT(list[i])
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) addDomain(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in api.Domain
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.ToLower(strings.Trim(strings.TrimSpace(in.Name), "."))
	if !validDomain(name, 2) {
		writeErr(w, http.StatusBadRequest, "name must be a DNS domain such as example.com")
		return
	}
	if s.cfg.DefaultDomain != "" && under(name, s.cfg.DefaultDomain) {
		writeErr(w, http.StatusBadRequest, "names under "+s.cfg.DefaultDomain+" are assigned, not verified: use "+o.Slug+"."+s.cfg.DefaultDomain)
		return
	}
	d, err := s.store.AddDomain(r.Context(), o, name)
	if err != nil {
		storeErr(w, err, "domain")
		return
	}
	s.audit(r.Context(), actor, o.ID, "domain.add", name, "")
	writeJSON(w, http.StatusCreated, withTXT(d))
}

func (s *Server) verifyDomain(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	d, err := s.store.GetDomain(r.Context(), o, r.PathValue("name"))
	if err != nil {
		storeErr(w, err, "domain")
		return
	}
	if d.Verified {
		writeJSON(w, http.StatusOK, withTXT(d))
		return
	}
	d = withTXT(d)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	records, err := s.cfg.Resolver.LookupTXT(ctx, d.TXTName)
	cancel()
	var dnsErr *net.DNSError
	if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
		writeErr(w, http.StatusBadGateway, "looking up "+d.TXTName+": "+err.Error())
		return
	}
	found := false
	for _, rec := range records {
		found = found || strings.TrimSpace(rec) == d.TXTValue
	}
	if !found {
		writeErr(w, http.StatusUnprocessableEntity, "no TXT record "+d.TXTName+" with value "+d.TXTValue+" yet; DNS changes can take a few minutes")
		return
	}

	// One organization per domain tree: the overlap check and the update
	// must not interleave with another verification.
	s.domainMu.Lock()
	defer s.domainMu.Unlock()
	all, err := s.store.VerifiedDomains(r.Context())
	if err != nil {
		storeErr(w, err, "domain")
		return
	}
	for _, other := range all {
		if other.Org != o.Slug && (under(d.Name, other.Name) || under(other.Name, d.Name)) {
			s.audit(r.Context(), actor, o.ID, "domain.verify.conflict", d.Name, "overlaps a domain of another organization")
			writeErr(w, http.StatusConflict, "this domain overlaps a domain verified by another organization")
			return
		}
	}
	if err := s.store.MarkDomainVerified(r.Context(), o, d.Name); err != nil {
		storeErr(w, err, "domain")
		return
	}
	s.audit(r.Context(), actor, o.ID, "domain.verify", d.Name, "")
	d, err = s.store.GetDomain(r.Context(), o, d.Name)
	if err != nil {
		storeErr(w, err, "domain")
		return
	}
	writeJSON(w, http.StatusOK, withTXT(d))
}

func (s *Server) deleteDomain(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	s.domainMu.Lock()
	defer s.domainMu.Unlock()
	d, err := s.store.GetDomain(r.Context(), o, name)
	if err != nil {
		storeErr(w, err, "domain")
		return
	}
	if d.Verified {
		// Refuse while a resource depends on it and nothing else covers it.
		domains, err := s.store.ListDomains(r.Context(), o)
		if err != nil {
			storeErr(w, err, "domain")
			return
		}
		resources, err := s.store.ListResources(r.Context(), o)
		if err != nil {
			storeErr(w, err, "resource")
			return
		}
		for _, res := range resources {
			if res.Hostname == "" || !under(res.Hostname, name) {
				continue
			}
			covered := s.cfg.DefaultDomain != "" && under(res.Hostname, o.Slug+"."+s.cfg.DefaultDomain)
			for _, other := range domains {
				covered = covered || (other.Verified && other.Name != name && under(res.Hostname, other.Name))
			}
			if !covered {
				writeErr(w, http.StatusConflict, "resource "+res.Name+" ("+res.Hostname+") uses this domain; delete it first")
				return
			}
		}
	}
	if err := s.store.DeleteDomain(r.Context(), o, name); err != nil {
		storeErr(w, err, "domain")
		return
	}
	s.audit(r.Context(), actor, o.ID, "domain.delete", name, "")
	w.WriteHeader(http.StatusNoContent)
}
