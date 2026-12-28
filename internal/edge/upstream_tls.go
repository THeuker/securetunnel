package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// reachError is a failure to get a connection to a target at all.
type reachError struct{ err error }

func (e *reachError) Error() string { return e.err.Error() }
func (e *reachError) Unwrap() error { return e.err }

// tlsError is a failed handshake with a target the connector did reach.
type tlsError struct{ err error }

func (e *tlsError) Error() string { return "TLS handshake with the target: " + e.err.Error() }
func (e *tlsError) Unwrap() error { return e.err }

const upstreamTLSTimeout = 10 * time.Second

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// tlsDialer sets up TLS with a route's target.
type tlsDialer struct {
	raw   dialFunc
	conf  *tls.Config
	names []string     // server names to try
	works atomic.Int32 // the index in names that worked last
}

// newTLSDialer prepares TLS for route r over connections from raw.
//
// TLS knows no server name for an IP address, so none is sent for one. Some
// servers refuse that, and get the public hostname instead.
func newTLSDialer(r Route, raw dialFunc) *tlsDialer {
	host := hostOnly(r.Target)
	d := &tlsDialer{raw: raw, conf: &tls.Config{}, names: []string{r.ServerName}}
	if r.ServerName == "" {
		d.names[0] = host
		if net.ParseIP(host) != nil && r.Hostname != "" {
			d.names = append(d.names, r.Hostname)
		}
	}
	if r.InsecureSkipVerify {
		// Nothing proves who the target is, so weak encryption gives away
		// little more, and the devices that need this are often old. They
		// may also fail on a first message that takes two packets, as it
		// does with post-quantum key exchange.
		d.conf.InsecureSkipVerify = true
		d.conf.MinVersion = tls.VersionTLS10
		for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			d.conf.CipherSuites = append(d.conf.CipherSuites, c.ID)
		}
		d.conf.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	} else if len(d.names) > 1 {
		// Sending the public hostname must not make a certificate for the
		// target's own address wrong: either will do.
		d.conf.InsecureSkipVerify = true // VerifyConnection does it
		d.conf.VerifyConnection = func(cs tls.ConnectionState) error { return verifyAny(cs, d.names, nil) }
	}
	return d
}

// verifyAny checks a certificate as crypto/tls does, for one of names. Nil
// roots are the system's.
func verifyAny(cs tls.ConnectionState, names []string, roots *x509.CertPool) error {
	opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	var first error
	for _, n := range names {
		opts.DNSName = n
		_, err := cs.PeerCertificates[0].Verify(opts)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: first}
}

// dial returns a dial function for http.Transport that offers protos.
func (d *tlsDialer) dial(protos ...string) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		start := int(d.works.Load())
		var first error
		for i := range d.names {
			n := (start + i) % len(d.names)
			c, err := d.handshake(ctx, network, addr, d.names[n], protos)
			if err == nil {
				d.works.Store(int32(n))
				return c, nil
			}
			if first == nil {
				first = err
			}
			// Another name only helps with a server that refused this one.
			var failed *tlsError
			var cert *tls.CertificateVerificationError
			var record tls.RecordHeaderError
			if !errors.As(err, &failed) || errors.As(err, &cert) || errors.As(err, &record) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				break
			}
		}
		return nil, first
	}
}

func (d *tlsDialer) handshake(ctx context.Context, network, addr, name string, protos []string) (net.Conn, error) {
	c, err := d.raw(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	conf := d.conf.Clone()
	conf.ServerName, conf.NextProtos = name, protos
	ctx, cancel := context.WithTimeout(ctx, upstreamTLSTimeout)
	defer cancel()
	tc := tls.Client(c, conf)
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, &tlsError{err}
	}
	return tc, nil
}
