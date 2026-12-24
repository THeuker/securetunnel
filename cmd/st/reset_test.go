package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/controlplane"
)

func testPort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// "st server reset" on a running server: it erases everything and serves
// again on the same ports, in the same process.
func TestServerReset(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	apiPort, edgePort := testPort(t), testPort(t)
	cfg := filepath.Join(dir, "server.yaml")
	yaml := fmt.Sprintf(`data_dir: %q
listen: 127.0.0.1:%d
edge_address: edge.st.test:%d
auth_url: https://auth.st.test:%d
console_url: https://console.st.test:%d
default_domain: st.test
edge:
  hostname: edge.st.test
  listen: { https: "127.0.0.1:%d", quic: "127.0.0.1:0" }
  tls: { mode: internal }
`, data, apiPort, edgePort, edgePort, edgePort, edgePort)
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.DiscardHandler)) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()

	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, n, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "console.st.test:") {
			addr = fmt.Sprintf("127.0.0.1:%d", edgePort)
		}
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	}}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	call := func(method, url, token, body string) (int, string) {
		req, _ := http.NewRequest(method, url, strings.NewReader(body))
		req.Header.Set("X-St-Console", "1")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	api, console := fmt.Sprintf("https://127.0.0.1:%d", apiPort), fmt.Sprintf("https://console.st.test:%d", edgePort)
	up := func() {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if c, _ := call("GET", console+"/setup/api/state", "", ""); c == 200 {
				return
			}
			if time.Now().After(end) {
				t.Fatal("the console does not answer")
			}
		}
	}
	up()
	readToken := func() string {
		b, _ := os.ReadFile(filepath.Join(data, "admin-token"))
		return strings.TrimSpace(string(b))
	}
	token := readToken()
	if c, out := call("POST", api+"/v1/orgs", token, `{"slug":"acme"}`); c != 201 {
		t.Fatalf("create: %d %s", c, out)
	}

	if err := runReset([]string{"-config", cfg}, strings.NewReader("yes\n")); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("reset without the hostname: %v", err)
	}
	if err := runReset([]string{"-config", cfg}, strings.NewReader("")); err == nil {
		t.Fatal("reset without an answer")
	}
	if c, out := call("GET", api+"/v1/orgs", token, ""); c != 200 || !strings.Contains(out, "acme") {
		t.Fatalf("after refusing: %d %s", c, out)
	}

	out := captureStdout(t, func() {
		if err := runReset([]string{"-config", cfg}, strings.NewReader("console.st.test\n")); err != nil {
			t.Error(err)
		}
	})
	_, link, ok := strings.Cut(out, console+"/setup#")
	if !ok || strings.Contains(out, "not done it yet") {
		t.Fatalf("output:\n%s", out)
	}
	link, _, _ = strings.Cut(link, "\n")
	up()
	if c, _ := call("GET", api+"/v1/orgs", token, ""); c != 401 {
		t.Fatalf("the old token: %d", c)
	}
	if c, out := call("GET", api+"/v1/orgs", readToken(), ""); c != 200 || strings.Contains(out, "acme") {
		t.Fatalf("organizations after the reset: %d %s", c, out)
	}
	if c, out := call("POST", console+"/setup/api/session", "", `{"token":"`+link+`"}`); c != 204 {
		t.Fatalf("setup link: %d %s", c, out)
	}
}

func captureStdout(t *testing.T, f func()) string {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	got := make(chan string)
	go func() { var b bytes.Buffer; _, _ = io.Copy(&b, r); got <- b.String() }()
	f()
	os.Stdout = old
	w.Close()
	return <-got
}

// A reset asked for while the server is stopped happens when it starts. It
// keeps the certificates of the server's own names, and nothing else.
func TestResetOfAStoppedServer(t *testing.T) {
	data := t.TempDir()
	cfg := controlplane.Config{Domain: "st.example.com", DataDir: data}
	if err := cfg.FillFromDomain(); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	srv, err := controlplane.Open(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	pin := srv.CAPin()
	srv.Close()

	certs := filepath.Join(data, "certs")
	issuer := filepath.Join(certs, "certificates", "acme-v02.api.letsencrypt.org-directory")
	own := []string{"console.st.example.com", "auth.st.example.com", "edge.st.example.com", "e1.example.net"}
	for _, n := range append([]string{"wiki.acme.st.example.com", "app.customer.com"}, own...) {
		if err := os.MkdirAll(filepath.Join(issuer, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mine := filepath.Join(data, "securetunnel-20260101-000000.db") // the admin's own backup
	aside := filepath.Join(data, "securetunnel.db-wal.before-restore-20260101-000000")
	for _, f := range []string{mine, aside} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if _, _, err := controlplane.RequestReset(context.Background(), data, "test", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlplane.RequestReset(context.Background(), data, "test", false); err == nil {
		t.Fatal("two resets at once")
	}
	if err := controlplane.Reset(cfg, certs, []string{"e1.example.net"}, log); err != nil {
		t.Fatal(err)
	}
	if controlplane.ResetRequested(data) {
		t.Fatal("the reset would run again")
	}
	left, _ := filepath.Glob(filepath.Join(issuer, "*"))
	if len(left) != len(own) {
		t.Fatalf("certificates left: %v", left)
	}
	if _, err := os.Stat(mine); err != nil {
		t.Fatalf("the admin's own backup: %v", err)
	}
	if _, err := os.Stat(aside); !os.IsNotExist(err) {
		t.Fatalf("the copy of an earlier restore: %v", err)
	}
	if srv, err = controlplane.Open(cfg, log); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.CAPin() == pin || !srv.SetupNeeded(context.Background()) {
		t.Fatal("not a new server")
	}
}
