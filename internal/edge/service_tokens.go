package edge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// ServiceTokenHeader carries a service token. "Authorization: Bearer
// sts_..." works too, for tools that can only send bearer tokens. Either is
// removed before the request reaches the app.
const ServiceTokenHeader = "X-St-Service-Token"

const serviceTokenPrefix = "sts_"

// serviceToken is a service token as this edge knows it, by secret hash.
type serviceToken struct {
	id, org, name string
	expires       time.Time // zero: never
}

func serviceTokens(list []api.EdgeServiceToken) map[string]serviceToken {
	out := make(map[string]serviceToken, len(list))
	for _, t := range list {
		out[strings.ToLower(t.Hash)] = serviceToken{id: t.ID, org: t.Org, name: t.Name, expires: t.ExpiresAt}
	}
	return out
}

// takeServiceToken returns the service token a request presents, if any,
// and removes it from the request.
func takeServiceToken(h http.Header) (string, bool) {
	if v := h.Values(ServiceTokenHeader); len(v) > 0 {
		h.Del(ServiceTokenHeader)
		return strings.TrimSpace(v[0]), true
	}
	a := h.Get("Authorization")
	if len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
		if tok := strings.TrimSpace(a[7:]); strings.HasPrefix(tok, serviceTokenPrefix) {
			h.Del("Authorization")
			return tok, true
		}
	}
	return "", false
}

// checkServiceToken finds an unexpired token of org by its secret.
func checkServiceToken(tokens map[string]serviceToken, secret, org string, now time.Time) (serviceToken, bool) {
	if !strings.HasPrefix(secret, serviceTokenPrefix) || len(secret) > 200 {
		return serviceToken{}, false
	}
	sum := sha256.Sum256([]byte(secret))
	t, ok := tokens[hex.EncodeToString(sum[:])]
	if !ok || t.org != org || (!t.expires.IsZero() && !now.Before(t.expires)) {
		return serviceToken{}, false
	}
	return t, true
}

// tokenUses collects when tokens were used, for the control plane's
// "last used" column. It is sent in batches, not per request.
type tokenUses struct {
	mu   sync.Mutex
	seen map[[2]string]time.Time // org, name
}

func (u *tokenUses) note(org, name string, t time.Time) {
	u.mu.Lock()
	if u.seen == nil {
		u.seen = map[[2]string]time.Time{}
	}
	u.seen[[2]string{org, name}] = t
	u.mu.Unlock()
}

func (u *tokenUses) take() []api.ServiceTokenUse {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.seen) == 0 {
		return nil
	}
	out := make([]api.ServiceTokenUse, 0, len(u.seen))
	for k, t := range u.seen {
		out = append(out, api.ServiceTokenUse{Org: k[0], Name: k[1], Time: t})
	}
	u.seen = nil
	return out
}

// reportTokenUse sends token use to the control plane every interval and
// once more when the edge closes. A failed report is retried next time.
func (e *Edge) reportTokenUse(stop <-chan struct{}) {
	defer e.wg.Done()
	interval := e.cfg.TokenUseInterval
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	send := func() {
		used := e.uses.take()
		if len(used) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := e.cfg.Auth.ServiceTokensUsed(ctx, used); err != nil {
			e.log.Warn("report service token use", "err", err)
			for _, u := range used {
				e.uses.note(u.Org, u.Name, u.Time)
			}
		}
	}
	for {
		select {
		case <-t.C:
			send()
		case <-stop:
			send()
			return
		}
	}
}
