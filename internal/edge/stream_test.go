package edge

import (
	"net/netip"
	"testing"
)

func TestTCPRouteRules(t *testing.T) {
	base := func(r Route) Route {
		r.Name, r.Site, r.Target, r.Type = "r", "home", "10.0.0.1:22", "tcp"
		return r
	}
	for name, c := range map[string]struct {
		r  Route
		ok bool
	}{
		"public port":                    {base(Route{Listen: ":2222"}), true},
		"public port, allowed addresses": {base(Route{Listen: ":2222", AllowIPs: []string{"192.0.2.7", "2001:db8::/32"}}), true},
		"sign-in by hostname":            {base(Route{Access: "sso", Hostname: "SSH.example.com"}), true},
		"sign-in with a port":            {base(Route{Access: "sso", Hostname: "ssh.example.com", Listen: ":22"}), false},
		"sign-in without a hostname":     {base(Route{Access: "sso"}), false},
		"public with a hostname":         {base(Route{Listen: ":2222", Hostname: "ssh.example.com"}), false},
		"sign-in with addresses":         {base(Route{Access: "sso", Hostname: "ssh.example.com", AllowIPs: []string{"192.0.2.7"}}), false},
		"a bad address":                  {base(Route{Listen: ":2222", AllowIPs: []string{"office"}}), false},
	} {
		routes := []Route{c.r}
		if err := validateRoutes(routes); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}

	r := []Route{base(Route{Listen: ":2222", AllowIPs: []string{"192.0.2.7", "198.51.100.0/24"}})}
	if err := validateRoutes(r); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"192.0.2.7": true, "::ffff:192.0.2.7": true, "198.51.100.200": true, "192.0.2.8": false, "2001:db8::1": false} {
		if got := r[0].allows(netip.MustParseAddr(ip)); got != want {
			t.Errorf("allows %s: %v", ip, got)
		}
	}
	if !(&Route{}).allows(netip.Addr{}) {
		t.Error("an empty list must let everyone in")
	}
}
