package e2e

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/edge"
)

// Browsers get a page when a service cannot be reached, everything else the
// line of text it always got. What an app answers itself stays as it is.
func TestErrorPages(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "the app's own 503", http.StatusServiceUnavailable)
	}))
	defer app.Close()
	target := strings.TrimPrefix(app.URL, "http://")
	v := newEnv(t, []edge.Route{
		{Name: "app", Hostname: "app.test", Site: "home", Target: target},
		{Name: "gone", Hostname: "gone.app.test", Site: "home", Target: "127.0.0.1:1"},
		{Name: "offline", Hostname: "offline.app.test", Site: "empty", Target: target},
	}, true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{target, "127.0.0.1:1"}}, true)
	c := v.client(false)
	for _, x := range []struct {
		host   string
		status int
		text   string // for scripts
		page   string // for browsers; "" when it is the app's own
	}{
		{"app.test", 503, "the app's own 503", ""},
		{"gone.app.test", 502, "Bad Gateway", "<h1>Not available - 502 bad gateway</h1>"},
		{"offline.app.test", 503, "Service Unavailable", "<h1>Not available - 503 service unavailable</h1>"},
		{"localhost", 404, "unknown host", "<h1>Unknown address - 404 not found</h1>"},
	} {
		for _, browser := range []bool{false, true} {
			req, _ := http.NewRequest("GET", "https://"+x.host+"/", nil)
			if browser {
				req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body, want := string(b), x.text
			if browser && x.page != "" {
				want = x.page
				if d := os.Getenv("OUT"); d != "" {
					_ = os.WriteFile(filepath.Join(d, x.host+".html"), b, 0o600)
				}
			}
			if resp.StatusCode != x.status || !strings.Contains(body, want) || strings.Contains(body, "SecureTunnel") != (browser && x.page != "") {
				t.Errorf("%s, browser %v: %d %s", x.host, browser, resp.StatusCode, body)
			}
			if strings.Contains(body, "127.0.0.1") {
				t.Errorf("%s names its target: %s", x.host, body)
			}
		}
	}
}
