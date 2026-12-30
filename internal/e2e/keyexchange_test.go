package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/tunnel"
	"github.com/quic-go/quic-go"
)

// Tunnels only come up with the post-quantum key exchange, whichever side
// is the one that cannot do it. Visitors may still use what they have.
func TestTunnelKeyExchange(t *testing.T) {
	v := newEnv(t, []edge.Route{{Name: "app", Type: "http", Hostname: "app.test", Site: "hq", Target: "127.0.0.1:1"}}, true)
	crt, key, err := v.ca.IssueConnector(pki.DefaultOrg, "hq", "c1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.WritePair(v.dir, "c1", crt, key); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	classical := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

	// The edge, against connectors with these key exchanges.
	dial := func(transport string, curves []tls.CurveID) (tls.CurveID, error) {
		c := &tls.Config{RootCAs: v.pool, ServerName: "localhost", Certificates: []tls.Certificate{pair}, NextProtos: []string{tunnel.ALPN}, CurvePreferences: curves}
		if transport == tunnel.TransportTCP {
			conn, err := tls.Dial("tcp", v.edge.Addrs().HTTPS, c)
			if err != nil {
				return 0, err
			}
			defer conn.Close()
			return conn.ConnectionState().CurveID, nil
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		conn, err := quic.DialAddr(ctx, v.edge.Addrs().QUIC, c, tunnel.QUICConfig())
		if err != nil {
			return 0, err
		}
		defer conn.CloseWithError(0, "")
		return conn.ConnectionState().TLS.CurveID, nil
	}
	for _, tr := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
		// Nil is what connectors before this rule offer.
		if id, err := dial(tr, nil); err != nil || id != tls.SecP384r1MLKEM1024 {
			t.Errorf("%s, an older connector: %s, %v", tr, id, err)
		}
		if id, err := dial(tr, classical); err == nil {
			t.Errorf("%s: the edge accepted a tunnel with %s", tr, id)
		}
		if id, err := dial(tr, []tls.CurveID{tls.X25519MLKEM768}); err == nil {
			t.Errorf("%s: the edge accepted a tunnel with %s", tr, id)
		}
	}

	// A visitor without post-quantum still gets an answer.
	visitor, err := tls.Dial("tcp", v.edge.Addrs().HTTPS, &tls.Config{RootCAs: v.pool, ServerName: "app.test", CurvePreferences: classical})
	if err != nil {
		t.Errorf("a classical visitor: %v", err)
	} else {
		visitor.Close()
	}

	// The connector, against an edge that cannot, and one that takes anything.
	scrt, skey, err := v.ca.IssueServer([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	spair, err := tls.X509KeyPair(scrt, skey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(v.ca.CertPEM)
	for _, tr := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
		for _, able := range []bool{false, true} {
			t.Run(fmt.Sprintf("connector/%s/%v", tr, able), func(t *testing.T) {
				offered := make(chan []tls.CurveID, 100)
				up := make(chan tls.CurveID, 100)
				sc := &tls.Config{Certificates: []tls.Certificate{spair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{tunnel.ALPN},
					GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { offered <- h.SupportedCurves; return nil, nil }}
				if !able {
					sc.CurvePreferences = classical
				}
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				var addr string
				if tr == tunnel.TransportTCP {
					l, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
					addr = l.Addr().String()
					go func() {
						for {
							c, err := l.Accept()
							if err != nil {
								return
							}
							s := tls.Server(c, sc)
							if s.HandshakeContext(ctx) == nil {
								up <- s.ConnectionState().CurveID
							}
							c.Close()
						}
					}()
				} else {
					l, err := quic.ListenAddr("127.0.0.1:0", sc, tunnel.QUICConfig())
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
					addr = l.Addr().String()
					go func() {
						for {
							c, err := l.Accept(ctx)
							if err != nil {
								return
							}
							up <- c.ConnectionState().TLS.CurveID
							c.CloseWithError(0, "")
						}
					}()
				}
				c, err := connector.New(connector.Config{Edge: addr, CAFile: filepath.Join(v.dir, "ca.crt"), CertFile: filepath.Join(v.dir, "c1.crt"), KeyFile: filepath.Join(v.dir, "c1.key"),
					Transport: tr, Allow: []string{"127.0.0.1:1"}}, testLogger(t))
				if err != nil {
					t.Fatal(err)
				}
				done := make(chan struct{})
				go func() { c.Run(ctx); close(done) }()
				defer func() { stop(); <-done }()

				if !able {
					// The second attempt comes after the first one failed.
					for range 2 {
						select {
						case <-offered:
						case <-time.After(10 * time.Second):
							t.Fatal("the connector did not try")
						}
					}
					select {
					case id := <-up:
						t.Errorf("tunnel with %s", id)
					default:
					}
					return
				}
				select {
				case id := <-up:
					if id != tls.SecP384r1MLKEM1024 {
						t.Errorf("tunnel with %s", id)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("no tunnel")
				}
			})
		}
	}
}
