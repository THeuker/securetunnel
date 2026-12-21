// Package connector runs inside a private network. It dials out to an edge,
// keeps the tunnel up, and dials allowed targets for streams the edge opens.
// It needs no inbound ports, no root and no network device.
package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"gopkg.in/yaml.v3"

	"github.com/THeuker/securetunnel/internal/tunnel"
)

// Config is the connector's YAML configuration.
type Config struct {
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
	// Connections is the number of parallel tunnel connections to keep.
	Connections int `yaml:"connections"`
	// Allow lists the host:port targets this connector may dial. Anything
	// else is refused, even if the edge asks for it.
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
	if c.CertFile == "" || c.KeyFile == "" {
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
		c.Connections = 2
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 10 * time.Second
	}
	if len(c.Allow) == 0 {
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
	allow   map[string]bool
	dialer  net.Dialer
}

// New validates cfg and loads the connector's certificate.
func New(cfg Config, log *slog.Logger) (*Connector, error) {
	if err := cfg.setDefaults(); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("connector certificate: %w", err)
	}
	tc := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ServerName:   cfg.ServerName,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{tunnel.ALPN},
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
	allow := make(map[string]bool, len(cfg.Allow))
	for _, a := range cfg.Allow {
		allow[normalize(a)] = true
	}
	return &Connector{
		cfg:     cfg,
		log:     log,
		tlsConf: tc,
		allow:   allow,
		dialer:  net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second},
	}, nil
}

// Run keeps cfg.Connections tunnels up until ctx is cancelled.
func (c *Connector) Run(ctx context.Context) error {
	var wg sync.WaitGroup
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
		c.serve(ctx, sess)
		if ctx.Err() == nil {
			log.Warn("tunnel closed, reconnecting", "transport", sess.Transport(), "uptime", time.Since(start).Round(time.Second))
		}
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
		}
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
	if h.Proto != tunnel.ProtoTCP {
		_ = tunnel.WriteReply(st, tunnel.StatusBadRequest, "unsupported protocol")
		st.Close()
		return
	}
	if !c.allow[normalize(h.Target)] {
		log.Warn("refused target not on allowlist")
		_ = tunnel.WriteReply(st, tunnel.StatusDenied, "target not on connector allowlist")
		st.Close()
		return
	}
	target, err := c.dialer.DialContext(ctx, "tcp", h.Target)
	if err != nil {
		log.Warn("dial target failed", "err", err)
		_ = tunnel.WriteReply(st, tunnel.StatusDialFailed, err.Error())
		st.Close()
		return
	}
	if err := tunnel.WriteReply(st, tunnel.StatusOK, ""); err != nil {
		target.Close()
		st.Close()
		return
	}
	log.Debug("stream opened")
	tunnel.Pipe(st, target)
}

func normalize(hostport string) string { return strings.ToLower(strings.TrimSpace(hostport)) }
