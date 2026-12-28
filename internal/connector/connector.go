// Package connector runs inside a private network. It dials out to an edge,
// keeps the tunnel up, and dials allowed targets for streams the edge opens.
// It needs no inbound ports, no root and no network device.
package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"gopkg.in/yaml.v3"

	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// Config is the connector's YAML configuration. A connector either runs
// from an enrolled state directory (StateDir: identity, edge address and a
// signed allowlist come from the control plane) or from static files
// (CertFile, KeyFile, Allow), as in the proof of concept.
type Config struct {
	// StateDir is the directory written by "st connector enroll".
	StateDir string `yaml:"state_dir"`
	// Edge is the edge's host:port. QUIC uses UDP and the fallback uses TCP
	// on the same port.
	Edge string `yaml:"edge"`
	// EdgeQUIC overrides the UDP address for QUIC when the edge listens for
	// QUIC on a different address than Edge. Defaults to Edge.
	EdgeQUIC string `yaml:"edge_quic"`
	// ServerName overrides the name checked on the edge's certificate.
	// Defaults to the host part of Edge.
	ServerName string `yaml:"server_name"`
	// CAFile verifies the edge's certificate. Empty means the system roots,
	// which is right for an edge with an ACME certificate.
	CAFile   string `yaml:"ca_file"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// Transport is auto (QUIC, falling back to TLS over TCP), quic or tcp.
	Transport string `yaml:"transport"`
	// QUICTimeout is how long auto waits for QUIC before falling back.
	QUICTimeout time.Duration `yaml:"quic_timeout"`
	// Connections is the number of parallel tunnels to keep, 1 by default.
	// For redundancy, run a second connector on another machine.
	Connections int `yaml:"connections"`
	// Allow lists the host:port targets this connector may dial. Anything
	// else is refused, even if the edge asks for it. A UDP target is
	// written udp/host:port.
	Allow []string `yaml:"allow"`
	// DialTimeout bounds dialing a target.
	DialTimeout time.Duration `yaml:"dial_timeout"`
}

// LoadConfig reads and validates a YAML config file.
func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.setDefaults()
}

func (c *Config) setDefaults() error {
	if c.StateDir != "" {
		if c.CertFile != "" || c.KeyFile != "" || len(c.Allow) > 0 {
			return errors.New("with state_dir, the certificate and allowlist come from the control plane: remove cert_file, key_file and allow")
		}
	}
	if c.Edge == "" {
		return errors.New("edge is required")
	}
	host, _, err := net.SplitHostPort(c.Edge)
	if err != nil {
		return fmt.Errorf("edge %q: %w", c.Edge, err)
	}
	if c.ServerName == "" {
		c.ServerName = host
	}
	if c.EdgeQUIC == "" {
		c.EdgeQUIC = c.Edge
	}
	if c.StateDir == "" && (c.CertFile == "" || c.KeyFile == "") {
		return errors.New("cert_file and key_file are required")
	}
	switch c.Transport {
	case "":
		c.Transport = "auto"
	case "auto", tunnel.TransportQUIC, tunnel.TransportTCP:
	default:
		return fmt.Errorf("transport %q: want auto, quic or tcp", c.Transport)
	}
	if c.QUICTimeout <= 0 {
		c.QUICTimeout = 3 * time.Second
	}
	if c.Connections <= 0 {
		c.Connections = 1
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 10 * time.Second
	}
	if c.StateDir == "" && len(c.Allow) == 0 {
		return errors.New("allow must list at least one host:port target")
	}
	for _, a := range c.Allow {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("allow entry %q: %w", a, err)
		}
	}
	return nil
}

// Connector keeps tunnels to the edge and serves streams on them.
type Connector struct {
	cfg     Config
	log     *slog.Logger
	tlsConf *tls.Config
	agent   *agent.Agent // nil for static configs
	allow   atomic.Pointer[allowlist]
	dialer  net.Dialer
	tunnels atomic.Int32 // open tunnels, for StatusFile
	// allowed is closed once the first allowlist is in.
	allowed   chan struct{}
	allowOnce sync.Once
	// statusMu keeps writers of StatusFile apart: the timer and each tunnel
	// that opens or closes. The last one then notes the latest count.
	statusMu sync.Mutex
}

type allowlist struct {
	version int64
	targets map[string]bool
}

// New validates cfg and loads the connector's certificate.
func New(cfg Config, log *slog.Logger) (*Connector, error) {
	var ag *agent.Agent
	if cfg.StateDir != "" {
		var err error
		if ag, err = agent.Load(cfg.StateDir, log); err != nil {
			return nil, err
		}
		if ag.State().Kind != "connector" {
			return nil, fmt.Errorf("%s holds an %s identity, not a connector", cfg.StateDir, ag.State().Kind)
		}
		if cfg.Edge == "" {
			cfg.Edge = ag.State().EdgeAddress
		}
	}
	if err := cfg.setDefaults(); err != nil {
		return nil, err
	}
	tc := &tls.Config{
		ServerName: cfg.ServerName,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{tunnel.ALPN},
	}
	if ag != nil {
		tc.GetClientCertificate = ag.GetClientCertificate
		// Trust public roots (an ACME edge) and the control plane's CA (an
		// edge using an internal certificate).
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		for _, c := range ag.CAPoolCerts() {
			pool.AddCert(c)
		}
		tc.RootCAs = pool
	} else {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("connector certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificates", cfg.CAFile)
		}
		tc.RootCAs = pool
	}
	c := &Connector{
		cfg:     cfg,
		log:     log,
		tlsConf: tc,
		agent:   ag,
		dialer:  net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second},
		allowed: make(chan struct{}),
	}
	if ag != nil {
		// The control plane alerts when a connector keeps polling but has
		// no tunnel to an edge.
		ag.ReportTunnels(func() int { return int(c.tunnels.Load()) })
	}
	al := &allowlist{version: -1, targets: map[string]bool{}}
	for _, a := range cfg.Allow {
		al.targets[normalize(a)] = true
	}
	c.allow.Store(al)
	return c, nil
}

// allowlistWait is how long a connector waits for its allowlist before it
// opens a tunnel.
const allowlistWait = 10 * time.Second

// AllowlistVersion is the version of the signed allowlist in force, or -1.
func (c *Connector) AllowlistVersion() int64 { return c.allow.Load().version }

// applyAllowlist verifies a signed allowlist from the control plane and
// installs it. It must be signed by the control plane, name this
// connector's org and site, and be newer than the one in force.
func (c *Connector) applyAllowlist(b []byte) (int64, error) {
	var signed api.SignedAllowlist
	if err := json.Unmarshal(b, &signed); err != nil {
		return 0, err
	}
	al, err := signed.Verify(c.agent.SigningKey())
	if err != nil {
		return 0, err
	}
	st := c.agent.State()
	if al.Org != st.Org || al.Site != st.Site {
		return 0, fmt.Errorf("allowlist is for %s/%s, not %s/%s", al.Org, al.Site, st.Org, st.Site)
	}
	cur := c.allow.Load()
	if al.Version < cur.version {
		return 0, fmt.Errorf("allowlist version %d is older than %d", al.Version, cur.version)
	}
	next := &allowlist{version: al.Version, targets: make(map[string]bool, len(al.Targets))}
	for _, t := range al.Targets {
		next.targets[normalize(t)] = true
	}
	c.allow.Store(next)
	c.allowOnce.Do(func() { close(c.allowed) })
	c.log.Info("applied allowlist", "version", al.Version, "targets", len(al.Targets))
	return al.Version, nil
}

// Run keeps cfg.Connections tunnels up until ctx is cancelled.
func (c *Connector) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	if c.agent != nil {
		wg.Add(2)
		go func() {
			defer wg.Done()
			c.agent.RunRenewal(ctx)
		}()
		go func() {
			defer wg.Done()
			c.agent.Watch(ctx, "/v1/connector/allowlist", agent.ConnectorCache, c.applyAllowlist)
		}()
	}
	if c.cfg.StateDir != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(statusEvery)
			defer t.Stop()
			for {
				c.writeStatus()
				select {
				case <-t.C:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	if c.agent != nil {
		// A tunnel brings requests at once, and without an allowlist the
		// connector would refuse them all. Not for long, though: an edge can
		// be there while the control plane is not.
		select {
		case <-c.allowed:
		case <-time.After(allowlistWait):
		case <-ctx.Done():
		}
	}
	for i := range c.cfg.Connections {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.loop(ctx, i)
		}()
	}
	wg.Wait()
	return ctx.Err()
}

func (c *Connector) loop(ctx context.Context, slot int) {
	log := c.log.With("slot", slot)
	backoff := time.Second
	for ctx.Err() == nil {
		sess, err := c.dial(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			wait := backoff/2 + rand.N(backoff/2+1)
			log.Warn("connect to edge failed", "edge", c.cfg.Edge, "err", err, "retry_in", wait.Round(time.Millisecond))
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		log.Info("connected to edge", "edge", c.cfg.Edge, "transport", sess.Transport())
		start := time.Now()
		c.tunnels.Add(1)
		c.writeStatus()
		c.serve(ctx, sess)
		c.tunnels.Add(-1)
		c.writeStatus()
		if ctx.Err() == nil {
			log.Warn("tunnel closed, reconnecting", "transport", sess.Transport(), "uptime", time.Since(start).Round(time.Second))
		}
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
			continue
		}
		// A tunnel that drops right away (a revoked certificate, an edge
		// restarting) backs off like a failed dial instead of spinning.
		wait := backoff/2 + rand.N(backoff/2+1)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func (c *Connector) dial(ctx context.Context) (tunnel.Session, error) {
	switch c.cfg.Transport {
	case tunnel.TransportQUIC:
		return c.dialQUIC(ctx)
	case tunnel.TransportTCP:
		return c.dialTLS(ctx)
	}
	qctx, cancel := context.WithTimeout(ctx, c.cfg.QUICTimeout)
	sess, err := c.dialQUIC(qctx)
	cancel()
	if err == nil {
		return sess, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	c.log.Debug("QUIC unavailable, falling back to TLS over TCP", "err", err)
	return c.dialTLS(ctx)
}

func (c *Connector) dialQUIC(ctx context.Context) (tunnel.Session, error) {
	conn, err := quic.DialAddr(ctx, c.cfg.EdgeQUIC, c.tlsConf.Clone(), tunnel.QUICConfig())
	if err != nil {
		return nil, fmt.Errorf("quic: %w", err)
	}
	return tunnel.NewQUICSession(conn), nil
}

func (c *Connector) dialTLS(ctx context.Context) (tunnel.Session, error) {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		Config:    c.tlsConf.Clone(),
	}
	conn, err := d.DialContext(ctx, "tcp", c.cfg.Edge)
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	if p := conn.(*tls.Conn).ConnectionState().NegotiatedProtocol; p != tunnel.ALPN {
		conn.Close()
		return nil, fmt.Errorf("tls: edge did not accept protocol %s (got %q)", tunnel.ALPN, p)
	}
	sess, err := tunnel.NewMuxClient(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return sess, nil
}

// serve accepts streams until the session ends or ctx is cancelled.
func (c *Connector) serve(ctx context.Context, sess tunnel.Session) {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		sess.Close()
	}()
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go c.handle(ctx, st)
	}
}

func (c *Connector) handle(ctx context.Context, st net.Conn) {
	_ = st.SetReadDeadline(time.Now().Add(10 * time.Second))
	h, err := tunnel.ReadHeader(st)
	if err != nil {
		_ = tunnel.WriteReply(st, tunnel.StatusBadRequest, err.Error())
		st.Close()
		return
	}
	_ = st.SetReadDeadline(time.Time{})
	log := c.log.With("route", h.Route, "target", h.Target)
	udp := h.Proto == tunnel.ProtoUDP
	if h.Proto != tunnel.ProtoTCP && !udp {
		_ = tunnel.WriteReply(st, tunnel.StatusBadRequest, "unsupported protocol")
		st.Close()
		return
	}
	network, allowed := "tcp", h.Target
	if udp {
		network, allowed = "udp", tunnel.UDPTarget(h.Target)
	}
	if !c.allow.Load().targets[normalize(allowed)] {
		log.Warn("refused target not on allowlist")
		_ = tunnel.WriteReply(st, tunnel.StatusDenied, "target not on connector allowlist")
		st.Close()
		return
	}
	target, err := c.dialer.DialContext(ctx, network, h.Target)
	if err != nil {
		log.Warn("dial target failed", "err", err)
		_ = tunnel.WriteReply(st, tunnel.StatusDialFailed, err.Error())
		st.Close()
		return
	}
	var packets *tunnel.Packets
	if udp {
		packets = tunnel.NewPackets(st)
		defer packets.Close()
	}
	if err := tunnel.WriteReply(st, tunnel.StatusOK, ""); err != nil {
		target.Close()
		st.Close()
		return
	}
	log.Debug("stream opened", "protocol", network)
	if udp {
		packets.Start()
		pipePackets(log, packets, target)
		return
	}
	tunnel.Pipe(st, target)
}

// pipePackets carries packets between the tunnel and a target until the edge
// ends the stream: it knows when a client has gone quiet.
func pipePackets(log *slog.Logger, p *tunnel.Packets, target net.Conn) {
	defer target.Close()
	go func() {
		buf := make([]byte, tunnel.MaxPacket)
		warned := false
		for {
			n, err := target.Read(buf)
			switch {
			case errors.Is(err, net.ErrClosed):
				return
			case err != nil:
				// Mostly "connection refused": nothing listens there now, and
				// that may change. The pause is for errors that stay.
				if !warned {
					log.Warn("udp target does not take packets", "err", err)
					warned = true
				}
				time.Sleep(10 * time.Millisecond)
			case p.Send(buf[:n]) != nil:
				p.Close()
				return
			}
		}
	}()
	for {
		select {
		case b := <-p.In():
			_, _ = target.Write(b)
		case <-p.Done():
			return
		}
	}
}

func normalize(hostport string) string { return strings.ToLower(strings.TrimSpace(hostport)) }
