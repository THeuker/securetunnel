// Package page writes the pages that visitors of a service get from
// SecureTunnel itself, such as a refusal. A page holds all it needs, its
// icon and styles too: a refused visitor can load nothing else from that
// host, and what they do load there belongs to the service.
package page

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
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

	icon = template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(favicon))
	tmpl = template.Must(template.New("page").Parse(source))
)

// Write answers a request with a page.
func Write(w http.ResponseWriter, status int, title, message string) {
	var b bytes.Buffer
	if err := tmpl.Execute(&b, struct {
		Title, Message string
		Icon           template.URL
	}{title, message, icon}); err != nil {
		http.Error(w, title, status)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}
