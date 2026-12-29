package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// Tunnels counts a site's open tunnels to this edge by connector.
func (e *Edge) Tunnels(org, site string) map[string]int {
	n := map[string]int{}
	for _, c := range e.Connectors(org, site) {
		if c.Replaced {
			n[c.Name] += 0 // it only finishes what it has
			continue
		}
		n[c.Name]++
	}
	return n
}

// Check reaches for a resource's target the way a visitor's request would,
// through one of this edge's tunnels, and says what stands in the way. It
// returns no content of the target.
func (e *Edge) Check(ctx context.Context, r api.Resource) api.ResourceCheck {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if r.Type == "tcp" {
		c, err := e.reg.dial(ctx, siteKey(r.Org, r.Site), r.Name, r.Target)
		if err != nil {
			return checkError(err)
		}
		c.Close()
		return api.ResourceCheck{Result: api.CheckOK}
	}
	if r.Type == "udp" {
		c, err := e.reg.dialProto(ctx, tunnel.ProtoUDP, siteKey(r.Org, r.Site), r.Name, r.Target)
		if err != nil {
			return checkError(err)
		}
		c.Close()
		return api.ResourceCheck{Result: api.CheckUDP}
	}
	rt := e.newHTTPRoute(Route{Org: r.Org, Name: r.Name, Type: "http", Site: r.Site, Target: r.Target,
		Hostname: r.Hostname,
		Scheme:   r.Scheme, ServerName: r.ServerName, InsecureSkipVerify: r.InsecureSkipVerify})
	tr := rt.proxy.Transport.(*visitorTransport).shared.Load()
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Scheme+"://"+r.Target+"/", nil)
	if err != nil {
		return api.ResourceCheck{Result: api.CheckUnreachable, Detail: err.Error()}
	}
	req.Host = r.Hostname
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return checkError(err)
	}
	defer resp.Body.Close()
	// Web servers answer plain HTTP on an HTTPS port with this.
	if r.Scheme == "http" && resp.StatusCode == http.StatusBadRequest {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		if strings.Contains(strings.ToUpper(string(b)), "HTTPS") {
			return api.ResourceCheck{Result: api.CheckWantsHTTPS}
		}
	}
	return api.ResourceCheck{Result: api.CheckOK, Status: resp.StatusCode}
}

func checkError(err error) api.ResourceCheck {
	var refused *StatusError
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var handshake *tlsError
	var reach *reachError
	switch {
	case errors.Is(err, ErrNoConnector):
		return api.ResourceCheck{Result: api.CheckNoConnector}
	case errors.As(err, &refused) && refused.Status == tunnel.StatusDenied:
		// The connector has not picked up the new target yet.
		return api.ResourceCheck{Result: api.CheckPending}
	case errors.As(err, &refused) && refused.Status == tunnel.StatusBadRequest:
		return api.ResourceCheck{Result: api.CheckOldConnector}
	case errors.As(err, &refused):
		return api.ResourceCheck{Result: api.CheckUnreachable, Detail: refused.Msg}
	case errors.As(err, &cert):
		return api.ResourceCheck{Result: api.CheckCertificate, Detail: cert.Err.Error()}
	case errors.As(err, &record), strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"):
		return api.ResourceCheck{Result: api.CheckWantsHTTP}
	case errors.As(err, &handshake):
		return api.ResourceCheck{Result: api.CheckTLS, Detail: handshake.err.Error()}
	case errors.As(err, &reach), errors.Is(err, context.DeadlineExceeded):
		return api.ResourceCheck{Result: api.CheckUnreachable, Detail: err.Error()}
	}
	return api.ResourceCheck{Result: api.CheckNoAnswer, Detail: err.Error()}
}
