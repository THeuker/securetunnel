package page

import (
	"bytes"
	"html"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	w := httptest.NewRecorder()
	Write(w, 403, NoAccess, `You are signed in as <script>alert(1)</script>.`)
	raw := w.Body.String()
	body := html.UnescapeString(raw) // the template writes + as an entity
	if w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	for _, want := range []string{
		"<title>No access - 403 forbidden</title>", "<h1>No access - 403 forbidden</h1>", "SecureTunnel</p>",
		`<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,`, `<img src="data:image/svg+xml;base64,`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(raw, "<script") {
		t.Error("the message is not escaped")
	}
	// Nothing on the page needs a second request.
	for _, m := range regexp.MustCompile(`(?:src|href|url)\s*[=(]\s*["']?([^"')\s>]+)`).FindAllStringSubmatch(body, -1) {
		if !strings.HasPrefix(m[1], "data:") {
			t.Errorf("the page loads %s", m[1])
		}
	}
}

func TestError(t *testing.T) {
	for accept, page := range map[string]bool{
		"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8": true,
		"": false, "*/*": false, "application/json": false,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept", accept)
		w := httptest.NewRecorder()
		Error(w, r, 503, "Not available", "It is {{Title}} offline.", "Service Unavailable")
		body := w.Body.String()
		if w.Code != 503 || strings.Contains(body, "<h1>Not available</h1>") != page || (!page && body != "Service Unavailable\n") {
			t.Errorf("Accept %q: %d %s", accept, w.Code, body)
		}
		if page && !strings.Contains(body, "<p>It is {{Title}} offline.</p>") {
			t.Errorf("the message changed: %s", body)
		}
	}
}

func TestFaviconIsTheConsoles(t *testing.T) {
	b, err := os.ReadFile("../../web/src/favicon.svg")
	if err != nil {
		t.Fatal(err)
	}
	// Git may check out either file with other line endings.
	lf := func(b []byte) []byte { return bytes.TrimSpace(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))) }
	if !bytes.Equal(lf(b), lf(favicon)) {
		t.Fatal("copy web/src/favicon.svg to internal/page/favicon.svg")
	}
}
