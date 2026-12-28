package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/page"
)

// AuthBackend is an enrolled edge's view of the control plane's sign-in
// service: it proxies the login and console hosts to the control plane and redeems codes
// over mutual TLS. It satisfies edge.AuthBackend.
type AuthBackend struct {
	a     *Agent
	proxy *httputil.ReverseProxy
}

// AuthBackend returns the sign-in backend for an enrolled edge.
func (a *Agent) AuthBackend() *AuthBackend {
	target, _ := url.Parse(a.state.Server)
	return &AuthBackend{a: a, proxy: &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // the control plane tells login and console hosts apart by it
			pr.SetXForwarded()
		},
		Transport: a.client.Transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			a.log.Warn("login host: control plane unreachable", "err", err)
			page.Error(w, r, http.StatusBadGateway, "Sign-in unavailable - 502 bad gateway", "Signing in does not work right now. Try again in a few minutes.", "sign-in is temporarily unavailable")
		},
	}}
}

func (b *AuthBackend) ServeAuth(w http.ResponseWriter, r *http.Request) { b.proxy.ServeHTTP(w, r) }

func (b *AuthBackend) Redeem(ctx context.Context, code, verifier, host string) (api.RedeemResponse, error) {
	var out api.RedeemResponse
	return out, b.post(ctx, "/v1/edge/sessions/redeem", api.RedeemRequest{Code: code, Host: host, Verifier: verifier}, &out)
}

func (b *AuthBackend) SignOut(ctx context.Context, token string) error {
	return b.post(ctx, "/v1/edge/sessions/signout", api.SignOutRequest{Token: token}, nil)
}

func (b *AuthBackend) ServiceTokensUsed(ctx context.Context, used []api.ServiceTokenUse) error {
	return b.post(ctx, "/v1/edge/service-tokens/used", api.ServiceTokensUsed{Used: used}, nil)
}

func (b *AuthBackend) AccessLog(ctx context.Context, events []api.AccessEvent) error {
	return b.post(ctx, "/v1/edge/access-log", api.AccessLog{Events: events}, nil)
}

func (b *AuthBackend) post(ctx context.Context, path string, in, out any) error {
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.a.state.Server+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if out == nil {
		resp, err := b.a.client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return apiError(resp.StatusCode, nil)
		}
		return nil
	}
	return do(b.a.client, req, out)
}
