// Package connector runs inside a private network. It dials out to an edge,
// keeps the tunnel up, and dials allowed targets for streams the edge opens.
// It needs no inbound ports, no root and no network device.
package connector

import (
	"cmp"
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
	// QUICRetry is when a connector that fell back to TCP first tries QUIC
	// again; the pauses then double. Tests shorten it.
	QUICRetry time.Duration `yaml:"-"`
	// Connections is the number of parallel tunnels to keep, 1 by default.
	// For redundancy, run a second connector on another machine.
	Connections int `yaml:"connections"`
	// Allow lists the host:port targets this connector may dial. Anything
	// else is refused, even if the edge asks for it. A UDP target is
	// written udp/host:port.
	Allow []string `yaml:"allow"`
	// DialTimeout bounds dialing a target.
	DialTimeout time.Duration `yaml:"dial_timeout"`
	// GoneAfter replaces goneAfter, for tests.
	GoneAfter time.Duration `yaml:"-"`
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
	if c.QUICRetry <= 0 {
		c.QUICRetry = time.Minute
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
	tunnels atomic.Int32   // open tunnels, for StatusFile
	old     sync.WaitGroup // tunnels that were replaced
	links   links
	pinned  bool // the config says which edge, whatever the list says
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
	pinned := cfg.StateDir == "" || cfg.Edge != "" || cfg.EdgeQUIC != "" || cfg.ServerName != ""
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
		ServerName:       cfg.ServerName,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: tunnel.KeyExchange(),
		NextProtos:       []string{tunnel.ALPN},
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
		pinned:  pinned,
		dialer:  net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second},
		allowed: make(chan struct{}),
	}
	if ag != nil {
		// The control plane alerts when a connector keeps polling but has
		// no tunnel to an edge.
		ag.Report(c.status)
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
	c.log.Info("applied allowlist", "version", al.Version, "targets", len(al.Targets), "edges", max(len(al.Edges), 1))
	c.setEdges(al.Edges)
	c.allowOnce.Do(func() { close(c.allowed) })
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
			c.agent.Watch(ctx, agent.ConnectorPath, agent.ConnectorCache, c.applyAllowlist)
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
	c.startLinks(ctx)
	wg.Wait()
	<-ctx.Done()
	// After ctx ends, nothing adds links.
	c.links.mu.Lock()
	c.links.mu.Unlock() //nolint:staticcheck // waits for a reconcile under way
	c.links.wg.Wait()
	c.old.Wait()
	return ctx.Err()
}

func (c *Connector) loop(ctx context.Context, l *link, slot int) {
	backoff := time.Second
	quicIn := c.cfg.QUICRetry
	var lost time.Time // when a tunnel that had worked for a while ended
	for ctx.Err() == nil {
		log := l.logger(c.log).With("slot", slot)
		sess, err := c.dial(ctx, l)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			wait := backoff/2 + rand.N(backoff/2+1)
			if time.Since(lost) < returnsWithin {
				wait = returnRetry/2 + rand.N(returnRetry/2)
			} else {
				backoff = min(backoff*2, time.Minute)
			}
			log.Warn("connect to edge failed", "err", err, "retry_in", wait.Round(time.Millisecond))
			if !sleep(ctx, wait) {
				return
			}
			continue
		}
		log.Info("connected to edge", "transport", sess.Transport())
		start := time.Now()
		c.opened(l, sess.RemoteAddr())
		last := c.hold(ctx, log, l, newSession(sess), &quicIn)
		c.closed(l)
		if ctx.Err() != nil {
			return
		}
		log.Warn("tunnel closed, reconnecting", "transport", last.Transport(), "uptime", time.Since(start).Round(time.Second))
		if time.Since(start) > workedAfter {
			backoff, lost = time.Second, time.Now()
			continue
		}
		// A tunnel that drops right away (a revoked certificate) backs off
		// like a failed dial instead of spinning.
		if !sleep(ctx, backoff/2+rand.N(backoff/2+1)) {
			return
		}
		backoff = min(backoff*2, time.Minute)
	}
}

const (
	// A tunnel that lasted for workedAfter was fine: an edge that turns a
	// connector away does so at once.
	workedAfter = 3 * time.Second
	// An edge that restarts is back within returnsWithin. Until then the
	// connector tries every returnRetry, so that services return with it.
	returnsWithin = time.Minute
	returnRetry   = time.Second
	// settleFor is how long the edge gets to know a new tunnel before the
	// old one takes no more streams.
	settleFor = time.Second
	// quicRetryMax is the longest pause between tries to get back to QUIC,
	// and quicSteady how long QUIC must last for them to start short again.
	quicRetryMax = 30 * time.Minute
	quicSteady   = 10 * time.Minute
)

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// hold serves a tunnel until it ends, and returns the last one: a tunnel over
// TCP is replaced as soon as QUIC works.
func (c *Connector) hold(ctx context.Context, log *slog.Logger, l *link, s *session, quicIn *time.Duration) *session {
	go c.serve(s)
	since := time.Now()
	for {
		var try <-chan time.Time
		if s.Transport() == tunnel.TransportTCP && c.cfg.Transport == "auto" {
			try = time.After(*quicIn)
		}
		select {
		case <-ctx.Done():
			s.finish()
			return s
		case <-s.Done():
			if s.Transport() == tunnel.TransportQUIC && time.Since(since) > quicSteady {
				*quicIn = c.cfg.QUICRetry
			}
			return s
		case <-try:
		}
		*quicIn = min(*quicIn*2, quicRetryMax)
		qctx, cancel := context.WithTimeout(ctx, c.cfg.QUICTimeout)
		q, err := c.dialQUIC(qctx, l)
		cancel()
		if err != nil {
			log.Debug("QUIC still unavailable", "err", err, "retry_in", *quicIn)
			continue
		}
		next := newSession(q)
		go c.serve(next)
		select {
		case <-next.Done():
			continue // it did not last
		case <-ctx.Done():
			next.Close()
			continue
		case <-time.After(settleFor):
		}
		log.Info("back to QUIC; the TCP tunnel finishes what is open on it")
		old := s
		old.retire()
		c.old.Go(func() {
			select {
			case <-old.empty:
				old.Close()
			case <-old.Done():
			case <-ctx.Done():
				old.finish()
			}
		})
		s, since = next, time.Now()
	}
}

func (c *Connector) dial(ctx context.Context, l *link) (tunnel.Session, error) {
	switch c.cfg.Transport {
	case tunnel.TransportQUIC:
		return c.dialQUIC(ctx, l)
	case tunnel.TransportTCP:
		return c.dialTLS(ctx, l)
	}
	qctx, cancel := context.WithTimeout(ctx, c.cfg.QUICTimeout)
	sess, err := c.dialQUIC(qctx, l)
	cancel()
	if err == nil {
		return sess, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	c.log.Debug("QUIC unavailable, falling back to TLS over TCP", "edge", l.name, "err", err)
	return c.dialTLS(ctx, l)
}

func (c *Connector) dialQUIC(ctx context.Context, l *link) (tunnel.Session, error) {
	t := l.target.Load()
	conn, err := quic.DialAddr(ctx, t.quic, c.tlsFor(t), tunnel.QUICConfig())
	if err != nil {
		return nil, fmt.Errorf("quic: %w", err)
	}
	return tunnel.NewQUICSession(conn), nil
}

func (c *Connector) dialTLS(ctx context.Context, l *link) (tunnel.Session, error) {
	t := l.target.Load()
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		Config:    c.tlsFor(t),
	}
	conn, err := d.DialContext(ctx, "tcp", t.edge)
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

// serve accepts streams until the session ends.
func (c *Connector) serve(s *session) {
	for {
		st, err := s.AcceptStream()
		if err != nil {
			s.Close()
			return
		}
		go c.handle(s, st)
	}
}

func (c *Connector) handle(s *session, st net.Conn) {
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
	flow, ok := s.begin()
	if !ok {
		st.Close() // the edge tries another tunnel
		return
	}
	defer s.end(flow)
	target, err := c.dialer.Dial(network, h.Target)
	flow.reached()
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
	flow.Conn = target
	if s.Transport() == tunnel.TransportTCP {
		v := &visitor{Conn: st, wait: cmp.Or(c.cfg.GoneAfter, goneAfter)}
		flow.ended = v.ended
		st = v
	}
	tunnel.Pipe(st, flow)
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
