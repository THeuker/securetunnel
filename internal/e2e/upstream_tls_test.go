package e2e

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/edge"
)

// tlsServer is a device with a self-signed certificate. It answers with the
// server name it was asked for, and echoes on an upgraded connection.
func tlsServer(t *testing.T, conf *tls.Config) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			_, _ = io.WriteString(w, "name="+r.TLS.ServerName)
			return
		}
		h, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no upgrade over "+r.Proto, http.StatusInternalServerError)
			return
		}
		c, rw, err := h.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		line, _ := rw.ReadString('\n')
		_, _ = io.WriteString(c, line)
	}))
	s.TLS = conf
	s.EnableHTTP2 = conf == nil || conf.MaxVersion == 0
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

// onlyName refuses handshakes by the server name in them, with an alert or,
// as Windows does, by hanging up.
func onlyName(ok func(string) bool, hangUp bool, tries *atomic.Int32) *tls.Config {
	return &tls.Config{GetConfigForClient: func(i *tls.ClientHelloInfo) (*tls.Config, error) {
		if ok(i.ServerName) {
			return nil, nil
		}
		tries.Add(1)
		if hangUp {
			i.Conn.Close()
		}
		return nil, errors.New("wrong name")
	}}
}

// Devices at an IP address, as they are found in real networks.
func TestDevicesBehindTheirOwnTLS(t *testing.T) {
	var alerts, hangups, none atomic.Int32
	named := func(n string) bool { return n != "" }
	var hello atomic.Int32
	small, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	go func() { // reads the first message only
		for {
			c, err := small.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 16<<10)
			n, _ := c.Read(b)
			hello.Store(int32(n))
			c.Close()
		}
	}()
	modern := tlsServer(t, nil)
	for _, c := range []struct {
		name, target string
		strict       bool
		serverName   string
		want         int
		body         string
	}{
		{name: "modern", target: modern, want: 200, body: "name="},
		{name: "strict", target: modern, strict: true, want: 502},
		{name: "rsa", target: tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_CBC_SHA}}), want: 200},
		{name: "tls11", target: tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}), want: 200},
		{name: "alert", target: tlsServer(t, onlyName(named, false, &alerts)), want: 200, body: "name=alert.test"},
		{name: "hangup", target: tlsServer(t, onlyName(named, true, &hangups)), want: 200, body: "name=hangup.test"},
		// Knows no public hostname: what worked without a name still does.
		{name: "nameless", target: tlsServer(t, onlyName(func(n string) bool { return n == "" }, false, &none)), want: 200, body: "name="},
		{name: "own", target: tlsServer(t, onlyName(func(n string) bool { return n == "nas" }, false, &none)), serverName: "nas", want: 200, body: "name=nas"},
		{name: "small", target: small.Addr().String(), want: 502},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := newEnv(t, []edge.Route{{Name: "app", Hostname: c.name + ".test", Site: "home", Target: c.target, Scheme: "https",
				InsecureSkipVerify: !c.strict, ServerName: c.serverName}}, true)
			v.startConnector(connOpts{site: "home", name: "c1", allow: []string{c.target}}, true)
			for range 2 {
				if code, body, _ := get(t, v.client(false), "https://"+c.name+".test/"); code != c.want || !strings.HasPrefix(body, c.body) {
					t.Fatalf("%d %.80q, want %d %q", code, body, c.want, c.body)
				}
				if code, _, err := send(v.client(false), "POST", "https://"+c.name+".test/"); code != c.want {
					t.Fatalf("POST: %d %v", code, err)
				}
			}
			if c.want != 200 {
				return
			}
			// An upgrade also works where requests use HTTP/2.
			conn, err := tls.Dial("tcp", v.edge.Addrs().HTTPS, &tls.Config{RootCAs: v.pool, ServerName: c.name + ".test"})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+c.name+".test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil || resp.StatusCode != 101 {
				t.Fatalf("upgrade: %v %v", resp, err)
			}
			_, _ = io.WriteString(conn, "hi\n")
			if line, err := br.ReadString('\n'); line != "hi\n" {
				t.Errorf("echo %q %v", line, err)
			}
		})
	}
	// The name that works is remembered.
	if a, h := alerts.Load(), hangups.Load(); a != 1 || h != 1 {
		t.Errorf("tried without a name %d and %d times, want once each", a, h)
	}
	// It must fit in one packet, also over a VPN.
	if n := hello.Load(); n == 0 || n > 1200 {
		t.Errorf("the first message is %d bytes", n)
	}
}
