// Package page writes the pages that visitors of a service get from
// SecureTunnel itself, such as a refusal. A page holds all it needs, its
// icon and styles too: a refused visitor can load nothing else from that
// host, and what they do load there belongs to the service.
package page

import (
	_ "embed"
	"encoding/base64"
	"html"
	"net/http"
	"strings"
)

// NoAccess is the title of a refusal.
const NoAccess = "No access - 403 forbidden"

var (
	// favicon.svg is a copy of web/src/favicon.svg.
	//
	//go:embed favicon.svg
	favicon []byte
	//go:embed page.html
	source string

	// The icon never changes, so it goes in once. html/template would do all
	// this too, but it adds 3 MB to the binary.
	layout = strings.ReplaceAll(source, "{{Icon}}", "data:image/svg+xml;base64,"+base64.StdEncoding.EncodeToString(favicon))
)

// Write answers a request with a page.
func Write(w http.ResponseWriter, status int, title, message string) {
	write(w, status, title, message, "", "'none'")
}

// Form is Write with HTML below the message, whose forms can only go to the
// page's own host. The caller escapes what is in it.
func Form(w http.ResponseWriter, status int, title, message, body string) {
	write(w, status, title, message, body, "'self'")
}

func write(w http.ResponseWriter, status int, title, message, body, formAction string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action "+formAction+"; frame-ancestors 'none'")
	w.WriteHeader(status)
	_, _ = strings.NewReplacer("{{Title}}", html.EscapeString(title), "{{Message}}", html.EscapeString(message), "{{Body}}", body).WriteString(w, layout)
}

// Error answers with a page in a browser, and with one line of text to
// scripts, apps and requests that a page makes itself.
func Error(w http.ResponseWriter, r *http.Request, status int, title, message, text string) {
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		Write(w, status, title, message)
		return
	}
	http.Error(w, text, status)
}
