package notify

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Organization admins choose their webhook URLs, and the control plane
// sends to them from inside the MSP's network. The guard keeps those
// requests off private, local and special-purpose addresses. It checks the
// address actually dialed, so DNS answers cannot get around it, and
// redirects are not followed.

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// Blocked says whether ip is one the guard refuses.
func Blocked(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ErrBlocked is why a guarded client did not connect.
var ErrBlocked = errors.New("refused: the address is private or local")

// GuardedClient is an HTTP client that refuses private and local addresses
// when it dials, so names and redirects cannot lead it to one. The control
// plane also uses it for the identity providers organizations enter.
func GuardedClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: transport(true)}
}

func webhookClient(guarded bool) *http.Client {
	return &http.Client{
		Transport:     transport(guarded),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func transport(guarded bool) *http.Transport {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if guarded {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || Blocked(ap.Addr()) {
				return ErrBlocked
			}
			return nil
		}
	}
	return &http.Transport{
		Proxy:               nil, // a proxy would dial for us, past the guard
		DialContext:         d.DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
	}
}

// CheckWebhookURL validates a webhook URL. Guarded URLs must use HTTPS and
// must not name a private or local address outright; names are checked
// again when they are dialed.
func CheckWebhookURL(raw string, guarded bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("url must be http(s)://host/path, with no user name")
	}
	if !guarded {
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("url must use https")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil && Blocked(ip) {
		return fmt.Errorf("url: %s is a private or local address", host)
	}
	if h := strings.ToLower(strings.TrimSuffix(host, ".")); h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return errors.New("url: localhost is not allowed")
	}
	return nil
}
