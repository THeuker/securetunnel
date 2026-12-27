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
