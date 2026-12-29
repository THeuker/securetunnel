package controlplane

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/notify"
	"github.com/THeuker/securetunnel/internal/store"
)

// AlertConfig is alerts: in the server config.
type AlertConfig struct {
	// OfflineAfter is how long a connector or edge may go without contact,
	// or a connector without a tunnel, before an alert opens. 5m by default.
	OfflineAfter time.Duration `yaml:"offline_after"`
	// CertificateWarning opens an alert when a certificate has less left:
	// its renewal has been failing. 6h by default.
	CertificateWarning time.Duration `yaml:"certificate_warning"`
	// SecretWarningDays opens an alert this many days before an identity
	// provider's secret expires. 30 by default.
	SecretWarningDays int `yaml:"secret_warning_days"`
	// CheckInterval is how often the rules run. 1m by default.
	CheckInterval time.Duration `yaml:"check_interval"`
}

func (c *AlertConfig) setDefaults() {
	if c.OfflineAfter <= 0 {
		c.OfflineAfter = 5 * time.Minute
	}
	if c.CertificateWarning <= 0 {
		c.CertificateWarning = 6 * time.Hour
	}
	if c.SecretWarningDays <= 0 {
		c.SecretWarningDays = 30
	}
	if c.CheckInterval <= 0 {
		c.CheckInterval = time.Minute
	}
}

// builtinFailures is how many health checks in a row the built-in edge
// may fail before it counts as offline.
const builtinFailures = 3

// alerter runs the alert rules and sends notifications.
type alerter struct {
	wake chan struct{} // a delivery is queued
	wg   sync.WaitGroup

	mu    sync.Mutex
	fails int // the built-in edge's failed health checks in a row
}

func (s *Server) startAlerts() {
	s.alerts.wake = make(chan struct{}, 1)
	s.alerts.wg.Add(2)
	go func() {
		defer s.alerts.wg.Done()
		t := time.NewTicker(s.cfg.Alerts.CheckInterval)
		defer t.Stop()
		for {
			if err := s.checkAlerts(context.Background()); err != nil {
				s.log.Warn("check alerts", "err", err)
			}
			select {
			case <-s.stop:
				return
			case <-t.C:
			}
		}
	}()
	go func() {
		defer s.alerts.wg.Done()
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			s.deliver(context.Background())
			select {
			case <-s.stop:
				return
			case <-t.C:
			case <-s.alerts.wake:
			}
		}
	}()
}

func (s *Server) wakeDelivery() {
	select {
	case s.alerts.wake <- struct{}{}:
	default:
	}
}

func when(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// firing is every alert whose rule holds now, by kind and subject.
func (s *Server) firing(ctx context.Context) (map[[2]string]store.Firing, error) {
	now := time.Now()
	cutoff := now.Add(-s.cfg.Alerts.OfflineAfter)
	certCutoff := now.Add(s.cfg.Alerts.CertificateWarning)
	out := map[[2]string]store.Firing{}
	add := func(f store.Firing) { out[[2]string{f.Kind, f.Subject}] = f }

	edges, err := s.store.EdgeHealth(ctx)
	if err != nil {
		return nil, err
	}
	// An edge that is down has an alert of its own.
	edgeUp := map[string]bool{BuiltinEdgeName: true}
	for _, e := range edges {
		edgeUp[e.Name] = !e.LastSeen.Before(cutoff)
	}
	conns, err := s.store.ConnectorHealth(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range conns {
		base := store.Firing{OrgID: c.OrgID, Subject: "connector:" + c.ID, Label: c.Org + " / " + c.Site + " / " + c.Name, Link: "/orgs/" + c.Org + "/sites"}
		if c.LastSeen.Before(cutoff) {
			f := base
			f.Kind, f.Detail = api.AlertConnectorOffline, "No contact since "+when(c.LastSeen)+"."
			add(f)
			continue // the rest would only repeat it
		}
		if c.Tunnels != nil && *c.Tunnels == 0 && c.TunnelSeen.Before(cutoff) {
			f := base
			f.Kind, f.Detail = api.AlertConnectorNoTunnel, "It reaches the control plane but has had no tunnel to an edge since "+when(c.TunnelSeen)+"."
			add(f)
		} else if missing := missingEdges(c, edgeUp, cutoff); len(missing) > 0 {
			f := base
			f.Kind, f.Detail = api.AlertConnectorNoTunnel, "It has no tunnel to "+strings.Join(missing, " or ")+", so visitors there cannot use it. Its network must let it reach every edge on port 443, TCP and UDP."
			add(f)
		}
		if c.ConfigError != "" {
			f := base
			f.Kind, f.Detail = api.AlertConfigRejected, c.ConfigError
			add(f)
		}
		if !c.CertNotAfter.IsZero() && c.CertNotAfter.Before(certCutoff) {
			f := base
			f.Kind, f.Detail = api.AlertCertExpiring, "Its certificate expires "+when(c.CertNotAfter)+"; renewing it has failed."
			add(f)
		}
	}

	for _, e := range edges {
		base := store.Firing{Subject: "edge:" + e.ID, Label: "Edge " + e.Name, Link: "/provider/edges"}
		if e.LastSeen.Before(cutoff) {
			f := base
			f.Kind, f.Detail = api.AlertEdgeOffline, "No contact since "+when(e.LastSeen)+"."
			add(f)
			continue
		}
		if e.ConfigError != "" {
			f := base
			f.Kind, f.Detail = api.AlertConfigRejected, e.ConfigError
			add(f)
		}
		if !e.CertNotAfter.IsZero() && e.CertNotAfter.Before(certCutoff) {
			f := base
			f.Kind, f.Detail = api.AlertCertExpiring, "Its certificate expires "+when(e.CertNotAfter)+"; renewing it has failed."
			add(f)
		}
	}
	if b, ok := s.builtin.status(ctx, s.notify.current()); ok {
		s.alerts.mu.Lock()
		if b.Health == "unhealthy" && b.HealthError != "rejected the latest config" {
			s.alerts.fails++
		} else {
			s.alerts.fails = 0
		}
		fails := s.alerts.fails
		s.alerts.mu.Unlock()
		base := store.Firing{Subject: "edge:" + BuiltinEdgeName, Label: "Built-in edge", Link: "/provider/edges"}
		if fails >= builtinFailures {
			f := base
			f.Kind, f.Detail = api.AlertEdgeOffline, "Its health check fails: "+b.HealthError
			add(f)
		}
		if b.ConfigError != "" {
			f := base
			f.Kind, f.Detail = api.AlertConfigRejected, b.ConfigError
			add(f)
		}
	}

	secrets, err := s.store.SecretExpiries(ctx)
	if err != nil {
		return nil, err
	}
	for _, e := range secrets {
		day, err := time.Parse(time.DateOnly, e.Expires)
		if err != nil {
			continue
		}
		if now.AddDate(0, 0, s.cfg.Alerts.SecretWarningDays).Before(day) {
			continue
		}
		f := store.Firing{OrgID: e.OrgID, Kind: api.AlertSecretExpiring, Subject: "secret:provider", Label: "Staff sign-in", Link: "/provider/sign-in"}
		if e.OrgID != "" {
			f.Subject, f.Label, f.Link = "secret:"+e.OrgID, "Sign-in for "+e.Org, "/orgs/"+e.Org+"/sign-in"
		}
		f.Detail = "The identity provider's client secret expires on " + e.Expires + ". Create a new one and enter it here."
		if !now.Before(day.AddDate(0, 0, 1)) {
			f.Detail = "The identity provider's client secret expired on " + e.Expires + ": sign-in fails until a new one is entered."
		}
		add(f)
	}

	lapsed, err := s.lapsedDomains(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range lapsed {
		o, err := s.store.GetOrg(ctx, d.Org)
		if err != nil {
			return nil, err
		}
		add(store.Firing{OrgID: o.ID, Kind: api.AlertDomainLapsed, Subject: "domain:" + d.Org + "/" + d.Name, Label: d.Name, Link: "/orgs/" + d.Org + "/domains",
			Detail: "Its TXT record " + withTXT(d).TXTName + " is gone, so services under it are off. Add the record again, and they come back within a few minutes."})
	}
	return out, nil
}

// missingEdges are the edges a connector has not reached for a while.
func missingEdges(c store.ConnectorHealth, up map[string]bool, cutoff time.Time) []string {
	var out []string
	for name, t := range c.Edges {
		if t.N == 0 && up[name] && t.SeenAt().Before(cutoff) {
			out = append(out, "the edge "+name)
		}
	}
	slices.Sort(out)
	return out
}

// checkAlerts opens alerts whose rule holds and resolves those whose rule
// no longer does.
func (s *Server) checkAlerts(ctx context.Context) error {
	fire, err := s.firing(ctx)
	if err != nil {
		return err
	}
	open, err := s.store.OpenAlerts(ctx)
	if err != nil {
		return err
	}
	queued := false
	for _, a := range open {
		k := [2]string{a.Kind, a.Subject}
		f, ok := fire[k]
		if !ok {
			if err := s.store.ResolveAlert(ctx, a.ID); err != nil {
				return err
			}
			s.log.Info("alert resolved", "kind", a.Kind, "subject", a.Subject)
			queued = true
			continue
		}
		delete(fire, k)
		if f.Detail != a.Detail {
			if err := s.store.UpdateAlertDetail(ctx, a.ID, f.Detail); err != nil {
				return err
			}
		}
	}
	for _, f := range fire {
		if _, err := s.store.RaiseAlert(ctx, f); err != nil {
			return err
		}
		s.log.Warn("alert", "kind", f.Kind, "subject", f.Label, "detail", f.Detail)
		queued = true
	}
	if queued {
		s.wakeDelivery()
	}
	return nil
}

// retryDelays are the waits before the second, third and fourth attempt.
var retryDelays = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute}

func (s *Server) deliver(ctx context.Context) {
	due, err := s.store.DueDeliveries(ctx, 50)
	if err != nil {
		s.log.Warn("read notifications to send", "err", err)
		return
	}
	for _, d := range due {
		err := s.send(ctx, d.Channel, notify.Message{Event: d.Event, Alert: d.Alert, URL: s.consoleLink(d.Alert.Link)})
		_ = s.store.ChannelResult(ctx, d.Channel.ID, err)
		if err == nil || d.Attempts >= len(retryDelays) {
			if err != nil {
				s.log.Warn("notification dropped after retries", "channel", d.Channel.Name, "org", d.Channel.Org, "err", err)
			}
			_ = s.store.DeliveryDone(ctx, d.ID)
			continue
		}
		s.log.Info("notification failed; will retry", "channel", d.Channel.Name, "org", d.Channel.Org, "err", err)
		_ = s.store.DeliveryRetry(ctx, d.ID, time.Now().Add(retryDelays[d.Attempts]))
	}
}

func (s *Server) send(ctx context.Context, ch store.Channel, m notify.Message) error {
	t, err := target(ch)
	if err != nil {
		return err
	}
	return s.sender.Send(ctx, t, m)
}

func target(ch store.Channel) (notify.Target, error) {
	t := notify.Target{Type: ch.Type, Secret: ch.Secret, Guarded: ch.Org != ""}
	if ch.Type == api.ChannelEmail {
		to, err := notify.ParseRecipients(ch.Target)
		if err != nil {
			return t, err
		}
		t.To = to
	} else {
		t.URL = ch.Target
	}
	return t, nil
}

func (s *Server) consoleLink(path string) string {
	if s.cfg.ConsoleURL == "" || path == "" {
		return ""
	}
	return s.cfg.ConsoleURL + "/#" + path
}

// AlertsCheck runs the alert rules now, for tests.
func (s *Server) AlertsCheck(ctx context.Context) error {
	if err := s.checkAlerts(ctx); err != nil {
		return fmt.Errorf("check alerts: %w", err)
	}
	return nil
}
