package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/page"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// TCP resources behind sign-in have a hostname on the HTTPS port. "st access
// tcp" opens one HTTP/1.1 request per connection with
//
//	Upgrade: securetunnel-tcp
//	Authorization: Bearer <session token from "st access login">
//
// or a service token, and after "101 Switching Protocols" the connection
// carries the TCP stream to the target. Policies see the method CONNECT and
// the path "/". Open streams are checked again with every config the edge
// applies, so a revoked session, a deleted token or a policy change closes
// them within moments.
const (
	// StreamProtocol is the Upgrade token for a TCP stream.
	StreamProtocol = "securetunnel-tcp"
	// The "st access login" endpoints on a TCP resource's hostname.
	CLILoginPath  = "/.st/auth/cli"
	CLITokenPath  = "/.st/auth/cli/token"
	CLILogoutPath = "/.st/auth/cli/logout"

	streamDialTimeout = 15 * time.Second
)

// stream is an open TCP stream, kept so it can be checked again.
type stream struct {
	org, route, host string
	sid              string // the user's session
	tokenID          string // or the service token
	principal        policy.Principal
	who              string
	ip               netip.Addr
	expires          time.Time // of the session or token; zero for never
	conn             net.Conn
}

func (e *Edge) serveStream(w http.ResponseWriter, req *http.Request, rt *httpRoute) {
	host := strings.ToLower(hostOnly(req.Host))
	v, start := &visit{}, time.Now()
	req = req.WithContext(withVisit(req.Context(), v))
	if p := req.URL.Path; p == CLILoginPath || p == CLITokenPath {
		if wait := e.overSignIn(req.RemoteAddr); wait > 0 {
			e.tooMany(w, req, rt, wait, reasonSignIns)
			e.logVisit(rt, v, req, http.StatusTooManyRequests, start)
			return
		}
	}
	switch req.URL.Path {
	case CLILoginPath:
		e.mu.RLock()
		authURL, eng := e.authURL, e.engines[rt.Org]
		e.mu.RUnlock()
		if e.cfg.Auth == nil || authURL == "" {
			page.Write(w, http.StatusServiceUnavailable, "Sign-in unavailable", "This edge has no sign-in service configured.")
			return
		}
		var ip netip.Addr
		if ap, ok := addrOf(req.RemoteAddr); ok {
			ip = ap.Addr()
		}
		if e.refusesEveryone(rt, streamRequest(ip, time.Now()), eng, w, host, v) {
			e.logVisit(rt, v, req, http.StatusForbidden, start)
			return
		}
		// The control plane checks the loopback port, state and challenge,
		// and sends the code to the waiting command.
		rd := "https://" + req.Host + req.URL.RequestURI()
		http.Redirect(w, req, authURL+"/auth/start?rd="+url.QueryEscape(rd), http.StatusFound)
		return
	case CLITokenPath:
		e.cliToken(w, req, host)
		return
	case CLILogoutPath:
		if req.Method != http.MethodPost {
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		if tok, ok := bearer(req.Header); ok && e.cfg.Auth != nil {
			if err := e.cfg.Auth.SignOut(req.Context(), tok); err != nil {
				e.log.Warn("sign out", "err", err)
				http.Error(w, "sign-out failed", http.StatusBadGateway)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !strings.EqualFold(req.Header.Get("Upgrade"), StreamProtocol) {
		page.Write(w, http.StatusOK, host+" is a TCP resource", "Connect to it with the SecureTunnel command: st access tcp "+host)
		return
	}
	if req.ProtoMajor != 1 {
		http.Error(w, "TCP streams need HTTP/1.1", http.StatusBadRequest)
		return
	}
	s, status, msg := e.streamAuth(req, rt, host)
	if status != 0 {
		e.logVisit(rt, v, req, status, start)
		http.Error(w, msg, status)
		return
	}

	ctx, cancel := context.WithTimeout(req.Context(), streamDialTimeout)
	up, err := e.reg.dial(ctx, siteKey(rt.Org, rt.Site), rt.Name, rt.Target)
	cancel()
	if err != nil {
		e.log.Warn("tcp dial failed", "route", rt.displayName(), "client", s.ip.String(), "err", err)
		status := http.StatusBadGateway
		if errors.Is(err, ErrNoConnector) {
			status = http.StatusServiceUnavailable
		}
		v.failed(failure(err))
		e.logVisit(rt, v, req, status, start)
		http.Error(w, http.StatusText(status), status)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		up.Close()
		http.Error(w, "cannot switch protocols", http.StatusInternalServerError)
		return
	}
	neverEnds(req.Context())
	_ = conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+StreamProtocol+"\r\n\r\n"); err != nil {
		conn.Close()
		up.Close()
		return
	}
	s.conn = conn
	if n := brw.Reader.Buffered(); n > 0 { // bytes sent before the 101
		early, _ := brw.Reader.Peek(n)
		s.conn = &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(bytes.Clone(early)), conn)}
	}
	if !e.addStream(s) {
		s.conn.Close()
		up.Close()
		return
	}
	defer e.removeStream(s)
	v.outcome = api.AccessOpened
	e.logVisit(rt, v, req, http.StatusSwitchingProtocols, start)
	start = time.Now()
	e.log.Info("tcp stream open", "route", rt.displayName(), "user", s.who, "client", s.ip.String())
	tunnel.Pipe(s.conn, up)
	e.log.Info("tcp stream closed", "route", rt.displayName(), "user", s.who, "client", s.ip.String(), "duration", time.Since(start).Round(time.Millisecond))
}

// streamAuth checks the credential of a stream request: a service token,
// or a session token from "st access login" for this host.
func (e *Edge) streamAuth(req *http.Request, rt *httpRoute, host string) (*stream, int, string) {
	e.mu.RLock()
	sessRevoked, svcTokens, eng := e.sessRevoked, e.svcTokens, e.engines[rt.Org]
	e.mu.RUnlock()
	if e.cfg.Auth == nil || e.cfg.SessionKey == nil {
		return nil, http.StatusServiceUnavailable, "sign-in is not configured on this edge"
	}
	now := time.Now()
	s := &stream{org: rt.Org, route: rt.Name, host: host}
	if ap, ok := addrOf(req.RemoteAddr); ok {
		s.ip = ap.Addr()
	}
	var visitor string // see overLimit
	if secret, present := takeServiceToken(req.Header); present {
		t, ok := checkServiceToken(svcTokens, secret, rt.Org, now)
		if e.limits.guess(rt.Org, s.ip, secret, ok, now) > 0 {
			visitOf(req.Context()).refused(reasonGuesses)
			return nil, http.StatusTooManyRequests, "too many wrong service tokens from this address: wait a minute"
		}
		if !ok {
			visitOf(req.Context()).refused(reasonToken)
			e.log.Info("service token refused", "org", rt.Org, "resource", rt.Name, "client", s.ip.String())
			return nil, http.StatusUnauthorized, "invalid or expired service token"
		}
		visitor = "token " + t.id
		s.tokenID, s.who, s.expires = t.id, "service token "+t.name, t.expires
		s.principal = policy.Principal{ServiceToken: t.name}
		e.uses.note(t.org, t.name, now)
	} else {
		tok, _ := bearer(req.Header)
		cl, err := api.VerifySession(e.cfg.SessionKey, tok)
		if err != nil || (cl.Kind != api.SessionApp && cl.Kind != api.SessionGuest) || cl.Host != host || cl.Org != rt.Org || sessRevoked[cl.SID] || eng.OldPIN(rt.Name, cl.Subject) {
			// Without this, st access would open the browser to sign in.
			if why := e.whyNobody(rt, streamRequest(s.ip, now), eng, host, visitOf(req.Context())); why != "" {
				return nil, http.StatusForbidden, strings.TrimSuffix(why, ".")
			}
			if e.overLimit(&rt.Route, "", s.ip) > 0 {
				visitOf(req.Context()).refused(reasonLimit)
				return nil, http.StatusTooManyRequests, "too many connections: wait a moment"
			}
			return nil, http.StatusUnauthorized, "sign-in required: run st access login " + host
		}
		s.sid, s.who, s.expires = cl.SID, firstNonEmpty(cl.Email, cl.Subject), time.Unix(cl.Expires, 0)
		visitor = "user " + cl.User
		s.principal = policy.Principal{ID: cl.User, Email: cl.Email, Name: cl.Name, Subject: cl.Subject, Groups: cl.Groups, Guest: cl.Kind == api.SessionGuest}
		if s.principal.Guest {
			s.who, visitor = guestLabel(cl), guestVisitor(cl)
		}
	}
	visitOf(req.Context()).who = s.who
	if e.overLimit(&rt.Route, visitor, s.ip) > 0 {
		visitOf(req.Context()).refused(reasonLimit)
		return nil, http.StatusTooManyRequests, "too many connections: wait a moment"
	}
	if eng == nil {
		visitOf(req.Context()).failed(reasonEngine)
		return nil, http.StatusServiceUnavailable, "access rules for this organization could not be loaded"
	}
	dec := eng.Authorize(s.principal, rt.Name, streamRequest(s.ip, now))
	if !dec.Allowed {
		visitOf(req.Context()).refused(dec.Refusal(rt.Name))
		e.log.Info("access denied", "org", rt.Org, "resource", rt.Name, "user", s.who, "method", "CONNECT",
			"client", s.ip.String(), "policies", dec.Policies, "errors", dec.Errors)
		if slices.Contains(dec.Policies, policy.AddressPolicyID(rt.Name)) {
			return nil, http.StatusForbidden, host + " cannot be opened from this network"
		}
		return nil, http.StatusForbidden, "no access to " + host
	}
	return s, 0, ""
}

func streamRequest(ip netip.Addr, now time.Time) policy.Request {
	return policy.Request{Method: "CONNECT", Path: "/", IP: ip, Time: now}
}

// cliToken redeems the one-time code "st access login" received on its
// loopback port, with the PKCE verifier only that command knows.
func (e *Edge) cliToken(w http.ResponseWriter, req *http.Request, host string) {
	w.Header().Set("Cache-Control", "no-store")
	if req.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	if e.cfg.Auth == nil {
		http.Error(w, "sign-in is not configured on this edge", http.StatusServiceUnavailable)
		return
	}
	var in api.CLITokenRequest
	if err := json.NewDecoder(io.LimitReader(req.Body, 4096)).Decode(&in); err != nil || in.Code == "" || in.Verifier == "" {
		writeJSONError(w, http.StatusBadRequest, "send code and verifier")
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 15*time.Second)
	defer cancel()
	resp, err := e.cfg.Auth.Redeem(ctx, in.Code, in.Verifier, host)
	if err != nil {
		e.log.Warn("sign-in code rejected", "host", host, "err", err)
		writeJSONError(w, http.StatusUnauthorized, "the sign-in code is invalid, expired or already used")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.Error{Error: msg})
}

// bearer returns a bearer token from the Authorization header.
func bearer(h http.Header) (string, bool) {
	scheme, tok, ok := strings.Cut(h.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(tok) == "" {
		return "", false
	}
	return strings.TrimSpace(tok), true
}

// addStream registers an open stream, unless access was withdrawn while it
// was being set up.
func (e *Edge) addStream(s *stream) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.streamAllowed(s, time.Now()) {
		return false
	}
	e.streams[s] = struct{}{}
	return true
}

func (e *Edge) removeStream(s *stream) {
	e.mu.Lock()
	delete(e.streams, s)
	e.mu.Unlock()
}

// recheckStreams closes the open streams that the current config no longer
// allows. Apply calls it after every change, and a timer once a minute for
// expiry and time-based policies.
func (e *Edge) recheckStreams() {
	now := time.Now()
	var drop []*stream
	e.mu.RLock()
	for s := range e.streams {
		if !e.streamAllowed(s, now) {
			drop = append(drop, s)
		}
	}
	e.mu.RUnlock()
	for _, s := range drop {
		e.log.Info("tcp stream closed: access withdrawn", "org", s.org, "resource", s.route, "user", s.who, "client", s.ip.String())
		s.conn.Close()
	}
}

// streamAllowed needs e.mu held.
func (e *Edge) streamAllowed(s *stream, now time.Time) bool {
	rt := e.routes[s.host]
	if rt == nil || rt.Type != "tcp" || rt.Org != s.org || rt.Name != s.route {
		return false
	}
	if !s.expires.IsZero() && !now.Before(s.expires) {
		return false
	}
	if s.sid != "" && e.sessRevoked[s.sid] {
		return false
	}
	if s.tokenID != "" {
		found := false
		for _, t := range e.svcTokens {
			if t.id == s.tokenID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	eng := e.engines[s.org]
	return eng != nil && eng.Authorize(s.principal, s.route, streamRequest(s.ip, now)).Allowed
}

// prefixConn replays bytes read before the connection was hijacked.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
