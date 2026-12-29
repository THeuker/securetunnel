// Package remoteedge runs an edge apart from the control plane: enrolled with
// it, with its config, sign-in and certificates from there.
package remoteedge

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
)

// healthFile says where and by which name "st health" asks the edge.
const healthFile = "health.json"

type healthTarget struct {
	Address  string `json:"address"`
	Hostname string `json:"hostname"`
}

// Defaults is the config of an edge that has only a state directory: it
// serves the usual ports, with certificates shared by all edges.
func Defaults(stateDir string) edge.Config {
	return edge.Config{
		StateDir: stateDir,
		Listen:   edge.Listen{HTTPS: ":443", HTTP: ":80"},
		TLS:      edge.TLS{Mode: "acme", ACME: edge.ACME{Storage: filepath.Join(stateDir, "certs")}},
	}
}

// Edge is a running remote edge.
type Edge struct {
	*edge.Edge
	ag  *agent.Agent
	log *slog.Logger
	wg  sync.WaitGroup
}

// Start brings up the edge enrolled in cfg.StateDir. ctx ends it.
func Start(ctx context.Context, cfg edge.Config, log *slog.Logger) (*Edge, error) {
	ag, err := agent.Load(cfg.StateDir, log.With("component", "agent"))
	if err != nil {
		return nil, err
	}
	if ag.State().Kind != pki.KindEdge {
		return nil, fmt.Errorf("%s holds a %s identity, not an edge", cfg.StateDir, ag.State().Kind)
	}
	if err := shareCertificates(ctx, &cfg, ag, log); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.ConnectorCAPool = ag.CAPool()
	cfg.Auth, cfg.SessionKey = ag.AuthBackend(), ag.SigningKey()
	inner, err := edge.New(cfg, log)
	if err != nil {
		return nil, err
	}
	if err := inner.Start(ctx); err != nil {
		return nil, err
	}
	e := &Edge{Edge: inner, ag: ag, log: log}
	ag.Report(func() url.Values {
		return url.Values{"no_certs": {strings.Join(head(e.NoCertificates(), 50), ",")}}
	})
	a := e.Addrs()
	if err := noteHealth(cfg.StateDir, a.HTTPS, cmp.Or(cfg.Hostname, cfg.SharedHostname)); err != nil {
		log.Warn("note where to check the health", "err", err)
	}
	log.Info("edge listening", "name", ag.State().Name, "https", a.HTTPS, "quic", a.QUIC, "http", a.HTTP, "control_plane", ag.State().Server)
	e.wg.Go(func() { ag.RunRenewal(ctx) })
	e.wg.Go(func() { e.watchCertificates(ctx) })
	e.wg.Go(func() {
		ag.Watch(ctx, agent.EdgePath, agent.EdgeCache, func(b []byte) (int64, error) {
			var c api.EdgeConfig
			if err := json.Unmarshal(b, &c); err != nil {
				return 0, err
			}
			return c.Version, e.Apply(c)
		})
	})
	return e, nil
}

// Wait returns when the context given to Start has ended.
func (e *Edge) Wait() { e.wg.Wait() }

// shareCertificates has an edge with certificates from ACME use the storage
// of all edges, and fills in what its config leaves out.
func shareCertificates(ctx context.Context, cfg *edge.Config, ag *agent.Agent, log *slog.Logger) error {
	set, err := ag.EdgeSettings(ctx)
	if err != nil && cfg.Hostname == "" {
		return fmt.Errorf("ask the control plane how edges get their certificates: %w", err)
	}
	if cfg.Hostname == "" {
		if set.TLSMode != "acme" {
			return errors.New("the control plane's own edge has its certificates from files, so they cannot be shared: give this edge an edge.yaml with tls.mode files and the same certificates")
		}
		cfg.Hostname = set.Hostname
		cfg.TLS.ACME.CA, cfg.TLS.ACME.Email = set.ACMECA, set.ACMEEmail
	}
	// Connectors ask every edge for the same name.
	cfg.SharedHostname = set.Hostname
	if cfg.TLS.Mode != "acme" {
		return nil
	}
	dir := cfg.TLS.ACME.Storage
	if dir == "" {
		dir = filepath.Join(cfg.StateDir, "certs")
	}
	st := ag.CertStorage(dir)
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := st.Share(sctx); err != nil {
		log.Warn("share this edge's certificates; trying again at the next start", "err", err)
	}
	cfg.CertStorage = st
	return nil
}

// watchCertificates tells the control plane soon when certificates come in.
func (e *Edge) watchCertificates(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	var last []string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if now := e.NoCertificates(); !slices.Equal(now, last) {
			last = now
			e.ag.Changed()
		}
	}
}

func head(s []string, n int) []string { return s[:min(n, len(s))] }

func noteHealth(dir, listen, hostname string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	b, _ := json.Marshal(healthTarget{Address: net.JoinHostPort(host, port), Hostname: hostname})
	return os.WriteFile(filepath.Join(dir, healthFile), b, 0o644)
}

// Health reports whether the edge with state in dir answers visitors.
func Health(ctx context.Context, dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, healthFile))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("the edge has not started yet")
	}
	if err != nil {
		return err
	}
	var h healthTarget
	if err := json.Unmarshal(b, &h); err != nil {
		return fmt.Errorf("%s: %w", healthFile, err)
	}
	return edge.Probe(ctx, h.Address, h.Hostname)
}
