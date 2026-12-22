package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Probe asks the HTTPS listener at addr for HealthPath, as a load balancer
// in front of the edge would, with serverName as the TLS server name and
// Host. It does not verify the certificate: it checks that the edge has one
// for serverName and answers, not who signed it. An unspecified listen
// address (":443", "0.0.0.0:443") is probed on loopback.
func Probe(ctx context.Context, addr, serverName string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	target := net.JoinHostPort(host, port)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, target)
		},
		TLSClientConfig:     &tls.Config{ServerName: serverName, InsecureSkipVerify: true}, //nolint:gosec // see above
		TLSHandshakeTimeout: 3 * time.Second,
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+serverName+HealthPath, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("HTTPS on %s: %w", addr, unwrapURL(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
		return fmt.Errorf("HTTPS on %s answered %s", addr, resp.Status)
	}
	return nil
}

// unwrapURL drops net/http's "Get <url>:" prefix, which only repeats the
// health path.
func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
