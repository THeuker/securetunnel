package controlplane

import (
	"net/http"
	"net/url"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/store"
)

func (s *Server) accessLogHandler(w http.ResponseWriter, r *http.Request, m machine) {
	if m.id.Kind != pki.KindEdge {
		writeErr(w, http.StatusForbidden, "edges only")
		return
	}
	var in api.AccessLog
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, e := range in.Events {
		switch e.Outcome {
		case api.AccessOpened, api.AccessRefused, api.AccessFailed:
		default:
			writeErr(w, http.StatusBadRequest, "unknown outcome")
			return
		}
	}
	if err := s.AccessLog(r.Context(), in.Events); err != nil {
		writeErr(w, http.StatusInternalServerError, "record the access log")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listAccessLog(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	ev, err := s.store.ListAccess(r.Context(), o, store.AccessFilter{
		Resource: q.Get("resource"), Outcome: q.Get("outcome"), Text: q.Get("q"), Limit: auditLimit(r)})
	if err != nil {
		storeErr(w, err, "access log")
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

// logRefusal puts someone who signed in and may not open a resource in the
// access log: they never get back to the edge, which logs everything else.
func (s *Server) logRefusal(r *http.Request, ss store.Session, res api.Resource, rd *url.URL, dec policy.Decision) {
	now := time.Now().UTC()
	path := rd.Path
	if res.Type == "tcp" {
		path = ""
	}
	if err := s.AccessLog(r.Context(), []api.AccessEvent{{Time: now, Until: now, Org: res.Org, Resource: res.Name, Who: userLabel(ss.User),
		Client: s.clientIP(r).Unmap().String(), Outcome: api.AccessRefused, Reason: dec.Refusal(res.Name), Status: http.StatusForbidden,
		Method: http.MethodGet, Path: path[:min(len(path), api.MaxAccessText)], Count: 1}}); err != nil {
		s.log.Warn("record a refusal in the access log", "err", err)
	}
}
