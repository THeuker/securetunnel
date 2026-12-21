package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestServiceTokenChecks(t *testing.T) {
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tokens := serviceTokens([]api.EdgeServiceToken{
		{ID: "svt_1", Org: "acme", Name: "ci", Hash: hash("sts_good")},
		{ID: "svt_2", Org: "acme", Name: "old", Hash: hash("sts_old"), ExpiresAt: now},
		{ID: "svt_3", Org: "acme", Name: "soon", Hash: hash("sts_soon"), ExpiresAt: now.Add(time.Second)},
	})
	for _, c := range []struct {
		secret, org string
		want        string
	}{
		{"sts_good", "acme", "ci"},
		{"sts_good", "globex", ""}, // another organization's resource
		{"sts_old", "acme", ""},    // expires exactly now
		{"sts_soon", "acme", "soon"},
		{"sts_bad", "acme", ""},
		{"good", "acme", ""}, // without the prefix
	} {
		got, ok := checkServiceToken(tokens, c.secret, c.org, now)
		if ok != (c.want != "") || got.name != c.want {
			t.Errorf("%s on %s: %+v %v, want %q", c.secret, c.org, got, ok, c.want)
		}
	}
}

func TestTakeServiceToken(t *testing.T) {
	for _, c := range []struct {
		header       http.Header
		want         string
		present      bool
		keepsAuthHdr bool
	}{
		{http.Header{"X-St-Service-Token": {" sts_a "}}, "sts_a", true, false},
		{http.Header{"Authorization": {"Bearer sts_b"}}, "sts_b", true, false},
		{http.Header{"Authorization": {"bearer sts_c"}}, "sts_c", true, false},
		{http.Header{"Authorization": {"Bearer app-token"}}, "", false, true},
		{http.Header{"Authorization": {"Basic c3RzX2Q="}}, "", false, true},
		{http.Header{}, "", false, false},
	} {
		h := c.header.Clone()
		got, present := takeServiceToken(h)
		if got != c.want || present != c.present || h.Get(ServiceTokenHeader) != "" || (h.Get("Authorization") != "") != c.keepsAuthHdr {
			t.Errorf("%v: %q %v, left %v", c.header, got, present, h)
		}
	}
}
