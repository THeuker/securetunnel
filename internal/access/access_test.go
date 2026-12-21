package access

import "testing"

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]Target{
		"ssh.example.com":              {Host: "ssh.example.com", Addr: "ssh.example.com:443"},
		"SSH.Example.com:8443":         {Host: "ssh.example.com", Addr: "ssh.example.com:8443"},
		"https://ssh.example.com/":     {Host: "ssh.example.com", Addr: "ssh.example.com:443"},
		"https://db.example.com:8443/": {Host: "db.example.com", Addr: "db.example.com:8443"},
	} {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "ssh.example.com:0", "ssh.example.com:x", "user@ssh.example.com", "ssh.example.com/path"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	if u := (Target{Host: "a.test", Addr: "a.test:443"}).URL(); u != "https://a.test" {
		t.Error(u)
	}
	if u := (Target{Host: "a.test", Addr: "a.test:8443"}).URL(); u != "https://a.test:8443" {
		t.Error(u)
	}
}
