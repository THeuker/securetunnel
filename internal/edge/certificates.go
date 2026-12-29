package edge

import (
	"context"
	"slices"
	"time"

	"github.com/caddyserver/certmagic"
)

// managedHost is a hostname that ACME gets certificates for.
type managedHost struct {
	asked   time.Time // when it last started trying
	hurried bool
	stop    context.CancelFunc // ends the tries
}

// ACME waits longer after every failure, in the end for hours. When a name
// starts to lead here, that wait is pointless, so then it starts over. Not
// sooner than hurryAfter, as it may be busy, nor more often than hurryAgain,
// because the certificate authority limits failures by the hour.
const (
	hurryAfter = 3 * time.Minute
	hurryAgain = 20 * time.Minute
)

// manage has ACME get and renew certificates for hosts.
func (e *Edge) manage(ctx context.Context, hosts []string) {
	for _, h := range hosts {
		hctx, stop := context.WithCancel(ctx)
		e.mu.Lock()
		old := e.managed[h]
		e.managed[h] = &managedHost{asked: time.Now(), hurried: old != nil, stop: stop}
		e.mu.Unlock()
		if old != nil {
			old.stop()
		}
		if err := e.magic.ManageAsync(hctx, []string{h}); err != nil {
			// The storage did not answer. What comes after that, certmagic
			// tries again by itself.
			e.log.Error("acme", "host", h, "err", err, "retry_in", storageRetry)
			go e.manageLater(hctx, h)
		}
	}
}

const storageRetry = 30 * time.Second

func (e *Edge) manageLater(ctx context.Context, host string) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(storageRetry):
		}
		err := e.magic.ManageAsync(ctx, []string{host})
		if err == nil {
			return
		}
		e.log.Error("acme", "host", host, "err", err, "retry_in", storageRetry)
	}
}

// EnsureCertificate reports whether the edge has a certificate for host. If
// not, and it leads here, call this to get one without a long wait.
func (e *Edge) EnsureCertificate(host string) bool {
	if e.magic == nil {
		return true // from files, or made on the spot
	}
	if e.HasCertificate(host) {
		return true
	}
	e.mu.Lock()
	m, ctx := e.managed[host], e.ctx
	hurry := m != nil && ctx != nil && m.mayHurry(time.Now())
	if hurry {
		m.asked = time.Now() // no second caller does the same
	}
	e.mu.Unlock()
	if hurry {
		e.log.Info("asking for a certificate again: the name leads here now", "host", host)
		e.manage(ctx, []string{host})
	}
	return false
}

// HasCertificate reports whether the edge has a certificate for host.
func (e *Edge) HasCertificate(host string) bool {
	if e.magic == nil {
		return true
	}
	return slices.ContainsFunc(e.magicCache.AllMatchingCertificates(host), func(c certmagic.Certificate) bool { return !c.Expired() })
}

// NoCertificates lists the hostnames it serves without a certificate.
func (e *Edge) NoCertificates() []string {
	e.mu.RLock()
	hosts := []string{e.cfg.Hostname, e.cfg.SharedHostname, e.authHost, e.consoleHost}
	for h := range e.routes {
		hosts = append(hosts, h)
	}
	e.mu.RUnlock()
	hosts = slices.DeleteFunc(hosts, func(h string) bool { return h == "" || e.HasCertificate(h) })
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

func (m *managedHost) mayHurry(now time.Time) bool {
	wait := hurryAfter
	if m.hurried {
		wait = hurryAgain
	}
	return now.Sub(m.asked) >= wait
}
