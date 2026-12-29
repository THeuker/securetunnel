package controlplane

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// Ownership of verified domains is checked again whenever the server starts.
// A domain whose TXT record is gone lapses: edges stop serving the hostnames
// under it until the record is back.
//
// Only an answer counts. While DNS cannot be reached, as may happen just
// after a boot, everything keeps working and the server keeps asking.

const (
	// lapseAfter is how many answers in a row must lack the record.
	lapseAfter = 2
	// lapsedEvery is how many rounds pass between looks at lapsed domains.
	lapsedEvery = 30
)

// errNoRecord is an answer without the record, unlike a failed lookup.
var errNoRecord = errors.New("no such TXT record")

// proveDomain looks for a domain's TXT record.
func (s *Server) proveDomain(ctx context.Context, d api.Domain) error {
	d = withTXT(d)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	records, err := s.cfg.Resolver.LookupTXT(ctx, d.TXTName)
	var dnsErr *net.DNSError
	if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
		return err
	}
	if !slices.ContainsFunc(records, func(v string) bool { return strings.TrimSpace(v) == d.TXTValue }) {
		return errNoRecord
	}
	return nil
}

func (s *Server) startDomainChecks() {
	if s.cfg.AllowUnverifiedHostnames {
		return // hostnames need no domain
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.domainChecks.Go(func() {
		<-s.stop
		cancel()
	})
	s.domainChecks.Go(func() {
		missed := map[[2]string]int{} // still to settle, with the answers that lacked the record
		listed := false
		t := time.NewTicker(s.cfg.DomainCheckInterval)
		defer t.Stop()
		for round := 0; ; round++ {
			if !listed {
				list, err := s.store.VerifiedDomains(ctx)
				if err != nil {
					s.log.Warn("list domains to check", "err", err)
				}
				listed = err == nil
				for _, d := range list {
					missed[[2]string{d.Org, d.Name}] = 0
				}
			}
			if len(missed) > 0 {
				s.recheckVerified(ctx, missed, round == 0)
			}
			if round%lapsedEvery == 0 {
				s.recheckLapsed(ctx)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
}

// eachDomain looks up domains a few at a time and calls f with each result,
// one call at a time.
func (s *Server) eachDomain(ctx context.Context, list []api.Domain, f func(api.Domain, error)) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 8)
	for _, d := range list {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			err := s.proveDomain(ctx, d)
			mu.Lock()
			defer mu.Unlock()
			if ctx.Err() == nil {
				f(d, err)
			}
		})
	}
	wg.Wait()
}

func (s *Server) recheckVerified(ctx context.Context, missed map[[2]string]int, first bool) {
	list, err := s.store.VerifiedDomains(ctx)
	if err != nil {
		s.log.Warn("list domains to check", "err", err)
		return
	}
	list = slices.DeleteFunc(list, func(d api.Domain) bool {
		_, ok := missed[[2]string{d.Org, d.Name}]
		return !ok
	})
	if len(list) == 0 {
		clear(missed) // removed in the meantime
		return
	}
	s.eachDomain(ctx, list, func(d api.Domain, err error) {
		k := [2]string{d.Org, d.Name}
		switch {
		case err == nil:
			delete(missed, k)
		case !errors.Is(err, errNoRecord):
			missed[k] = 0
			if first {
				s.log.Warn("cannot check who owns a domain yet; its services keep working and the check is repeated", "org", d.Org, "domain", d.Name, "err", err)
			}
		default:
			if missed[k]++; missed[k] < lapseAfter {
				return
			}
			if err := s.lapseDomain(ctx, d); err != nil {
				s.log.Error("turn off a domain", "org", d.Org, "domain", d.Name, "err", err)
				return
			}
			delete(missed, k)
		}
	})
}

func (s *Server) lapseDomain(ctx context.Context, d api.Domain) error {
	o, err := s.store.GetOrg(ctx, d.Org)
	if err != nil {
		return err
	}
	s.domainMu.Lock()
	defer s.domainMu.Unlock()
	if err := s.store.MarkDomainLapsed(ctx, o, d.Name); err != nil {
		return err
	}
	s.audit(ctx, "system", o.ID, "domain.lapse", d.Name, "its TXT record is gone")
	s.log.Warn("a domain is no longer verified: its TXT record is gone, so its services are off until it is back", "org", d.Org, "domain", d.Name, "record", withTXT(d).TXTName)
	s.changed(ctx)
	return nil
}

// recheckLapsed turns domains on again whose record is back.
func (s *Server) recheckLapsed(ctx context.Context) {
	list, err := s.store.LapsedDomains(ctx)
	if err != nil {
		s.log.Warn("list lapsed domains", "err", err)
		return
	}
	s.eachDomain(ctx, list, func(d api.Domain, err error) {
		if err != nil {
			return
		}
		o, err := s.store.GetOrg(ctx, d.Org)
		if err == nil {
			_, err = s.markVerified(ctx, "system", o, d.Name)
		}
		if err != nil {
			s.log.Warn("turn on a domain", "org", d.Org, "domain", d.Name, "err", err)
		}
	})
}

// markVerified records that o proved it owns a domain, unless it overlaps
// one of another organization.
func (s *Server) markVerified(ctx context.Context, actor string, o api.Organization, name string) (conflict bool, err error) {
	// One organization per domain tree: the overlap check and the update
	// must not interleave with another verification.
	s.domainMu.Lock()
	defer s.domainMu.Unlock()
	all, err := s.store.VerifiedDomains(ctx)
	if err != nil {
		return false, err
	}
	for _, other := range all {
		if other.Org != o.Slug && (under(name, other.Name) || under(other.Name, name)) {
			return true, nil
		}
	}
	if err := s.store.MarkDomainVerified(ctx, o, name); err != nil {
		return false, err
	}
	s.audit(ctx, actor, o.ID, "domain.verify", name, "")
	s.changed(ctx) // services under it may have been off
	return false, nil
}

// lapsedDomains lists the domains whose hostnames are off: none when
// hostnames need no domain.
func (s *Server) lapsedDomains(ctx context.Context) ([]api.Domain, error) {
	if s.cfg.AllowUnverifiedHostnames {
		return nil, nil
	}
	return s.store.LapsedDomains(ctx)
}

// withoutLapsed leaves out routes on hostnames whose domain has lapsed.
func (s *Server) withoutLapsed(ctx context.Context, routes []api.Resource) ([]api.Resource, error) {
	lapsed, err := s.lapsedDomains(ctx)
	if err != nil || len(lapsed) == 0 {
		return routes, err
	}
	verified, err := s.store.VerifiedDomains(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(routes, func(r api.Resource) bool {
		if r.Hostname == "" || s.cfg.DefaultDomain != "" && under(r.Hostname, r.Org+"."+s.cfg.DefaultDomain) {
			return false
		}
		covers := func(d api.Domain) bool { return d.Org == r.Org && under(r.Hostname, d.Name) }
		return slices.ContainsFunc(lapsed, covers) && !slices.ContainsFunc(verified, covers)
	}), nil
}
