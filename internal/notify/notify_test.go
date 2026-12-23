package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestBlocked(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"::1", "::", "fd12::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "224.0.0.1"} {
		if !Blocked(netip.MustParseAddr(ip)) {
			t.Errorf("%s is not blocked", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "52.96.0.1", "2606:4700::1111"} {
		if Blocked(netip.MustParseAddr(ip)) {
			t.Errorf("%s is blocked", ip)
		}
	}
}

// The guard checks the address dialed, so a name that resolves to a local
// address is refused too.
func TestGuardChecksTheDialedAddress(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	s := NewSender(nil, false)
	err := s.Send(context.Background(), Target{Type: api.ChannelSlack, URL: "https://localhost" + port + "/x", Guarded: true}, Message{Event: Test})
	if err == nil || !strings.Contains(err.Error(), "private or local") {
		t.Fatalf("guarded send to localhost: %v", err)
	}
	// Unguarded, it gets as far as the TLS handshake with the test
	// server's own certificate.
	err = s.Send(context.Background(), Target{Type: api.ChannelSlack, URL: "https://localhost" + port + "/x"}, Message{Event: Test})
	if err == nil || strings.Contains(err.Error(), "private or local") {
		t.Fatalf("unguarded send: %v", err)
	}
}

func TestCheckWebhookURL(t *testing.T) {
	for _, u := range []string{"https://hooks.slack.com/services/x", "https://prod-12.westeurope.logic.azure.com:443/workflows/x"} {
		if err := CheckWebhookURL(u, true); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	if err := CheckWebhookURL("http://10.0.0.5:8080/hook", false); err != nil {
		t.Errorf("provider channels may use internal addresses: %v", err)
	}
	for _, u := range []string{"ftp://x/y", "https://", "https://a:b@x/y", "http://x/y", "https://192.168.0.1/", "https://foo.localhost/"} {
		if CheckWebhookURL(u, true) == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestSubjectIsOneLine(t *testing.T) {
	m := Message{Event: Opened, Alert: api.Alert{Kind: api.AlertConnectorOffline, Label: "acme\r\nBcc: evil@example.com"}}
	if s := Subject(m); strings.ContainsAny(s, "\r\n") || s != "[SecureTunnel] Connector offline: acme Bcc: evil@example.com" {
		t.Fatalf("subject %q", s)
	}
}

func TestParseRecipients(t *testing.T) {
	got, err := ParseRecipients(" a@x.test, Bo <b@x.test> ,")
	if err != nil || strings.Join(got, ",") != "a@x.test,b@x.test" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "nope", strings.Repeat("a@x.test,", 11)} {
		if _, err := ParseRecipients(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
