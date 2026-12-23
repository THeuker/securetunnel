package controlplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/edge"
)

// AddMetrics adds more metrics to /metrics, such as the built-in edge's.
func (s *Server) AddMetrics(f func(io.Writer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.extraMetrics = append(s.extraMetrics, f)
}

// MetricsAddr is the address metrics are served on, once started.
func (s *Server) MetricsAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.metricsAddr
}

func (s *Server) startMetrics() error {
	if s.cfg.MetricsListen == "" {
		return nil
	}
	ln, err := net.Listen("tcp", s.cfg.MetricsListen)
	if err != nil {
		return fmt.Errorf("listen metrics: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		if err := s.writeMetrics(r.Context(), &b); err != nil {
			s.log.Warn("metrics", "err", err)
			http.Error(w, "metrics unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(b.Bytes())
	})
	s.mu.Lock()
	s.metricsAddr = ln.Addr().String()
	s.mu.Unlock()
	s.metrics = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelDebug)}
	go func() {
		if err := s.metrics.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("metrics stopped", "err", err)
		}
	}()
	s.log.Info("metrics listening", "addr", s.metricsAddr)
	return nil
}

type gauge struct {
	name, help string
	samples    map[string]float64 // labels -> value
}

func (g *gauge) set(labels string, v float64) {
	if g.samples == nil {
		g.samples = map[string]float64{}
	}
	g.samples[labels] = v
}

func (g *gauge) add(labels string, v float64) {
	g.set(labels, g.samples[labels]+v)
}

func (g *gauge) write(w io.Writer) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", g.name, g.help, g.name)
	keys := make([]string, 0, len(g.samples))
	for k := range g.samples {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "" {
			fmt.Fprintf(w, "%s %g\n", g.name, g.samples[k])
		} else {
			fmt.Fprintf(w, "%s{%s} %g\n", g.name, k, g.samples[k])
		}
	}
}

func (s *Server) writeMetrics(ctx context.Context, w io.Writer) error {
	q := edge.LabelValue
	now := time.Now()
	cutoff := now.Add(-s.cfg.Alerts.OfflineAfter)

	conns := &gauge{name: "st_connectors", help: "Active connectors by organization, site and state: online, offline or no_tunnel."}
	certs := &gauge{name: "st_certificate_expiry_seconds", help: "Seconds until a connector's or edge's certificate expires."}
	list, err := s.store.ConnectorHealth(ctx)
	if err != nil {
		return err
	}
	for _, c := range list {
		state := "online"
		switch {
		case c.LastSeen.Before(cutoff):
			state = "offline"
		case c.Tunnels != nil && *c.Tunnels == 0 && c.TunnelSeen.Before(cutoff):
			state = "no_tunnel"
		}
		for _, st := range []string{"online", "offline", "no_tunnel"} {
			conns.add(fmt.Sprintf(`org="%s",site="%s",state="%s"`, q(c.Org), q(c.Site), st), 0)
		}
		conns.add(fmt.Sprintf(`org="%s",site="%s",state="%s"`, q(c.Org), q(c.Site), state), 1)
		if !c.CertNotAfter.IsZero() {
			certs.set(fmt.Sprintf(`kind="connector",org="%s",site="%s",name="%s"`, q(c.Org), q(c.Site), q(c.Name)), c.CertNotAfter.Sub(now).Seconds())
		}
	}

	edges := &gauge{name: "st_edges", help: "Edges by state: online or offline. The built-in edge counts too."}
	edges.set(`state="online"`, 0)
	edges.set(`state="offline"`, 0)
	el, err := s.store.EdgeHealth(ctx)
	if err != nil {
		return err
	}
	for _, e := range el {
		state := "online"
		if e.LastSeen.Before(cutoff) {
			state = "offline"
		}
		edges.add(`state="`+state+`"`, 1)
		if !e.CertNotAfter.IsZero() {
			certs.set(fmt.Sprintf(`kind="edge",name="%s"`, q(e.Name)), e.CertNotAfter.Sub(now).Seconds())
		}
	}
	s.alerts.mu.Lock()
	fails := s.alerts.fails
	s.alerts.mu.Unlock()
	if s.builtin.isRunning() {
		state := "online"
		if fails >= builtinFailures {
			state = "offline"
		}
		edges.add(`state="`+state+`"`, 1)
	}

	alerts := &gauge{name: "st_alerts_open", help: "Open alerts by kind."}
	byKind, err := s.store.OpenAlertsByKind(ctx)
	if err != nil {
		return err
	}
	for _, k := range api.AlertKinds {
		alerts.set(`kind="`+k+`"`, float64(byKind[k]))
	}

	orgs := &gauge{name: "st_organizations", help: "Organizations."}
	ol, err := s.store.ListOrgs(ctx)
	if err != nil {
		return err
	}
	orgs.set("", float64(len(ol)))

	for _, g := range []*gauge{orgs, conns, edges, alerts, certs} {
		g.write(w)
	}
	s.mu.Lock()
	extra := append([]func(io.Writer){}, s.extraMetrics...)
	s.mu.Unlock()
	for _, f := range extra {
		f(w)
	}
	return nil
}
