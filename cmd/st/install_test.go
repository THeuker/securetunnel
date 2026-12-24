package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// deploy/install.sh against stand-ins for Docker and the system's tools.
func TestInstallScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	script, _ := filepath.Abs("../../deploy/install.sh")
	bin := t.TempDir()
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("id", "echo 0")
	stub("ss", `[ "$2" = "sport = :$BUSY" ] && echo LISTEN; exit 0`)
	stub("ip", "echo '2: eth0    inet 203.0.113.5/24 brd 203.0.113.255 scope global eth0'")
	stub("getent", `case $2 in *.missing.test) exit 2 ;; *.nat.test) echo "198.51.100.9 STREAM" ;; *) echo "203.0.113.5 STREAM" ;; esac`)
	stub("install", `for d; do :; done; mkdir -p "$d"`)
	stub("curl", "exit 0")
	stub("docker", `echo "$*" >>"$CALLS"; case "$*" in *setup-link*) echo LINK ;; esac; exit 0`)

	run := func(dir string, env ...string) (string, string, error) {
		calls := filepath.Join(t.TempDir(), "calls")
		cmd := exec.Command(sh, filepath.ToSlash(script))
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"CALLS="+filepath.ToSlash(calls), "ST_DIR="+filepath.ToSlash(dir), "BUSY=none")
		if runtime.GOOS == "windows" {
			cmd.Env = append(cmd.Env, "MSYS_NO_PATHCONV=1")
		}
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		c, _ := os.ReadFile(calls)
		return string(out), string(c), err
	}

	dir := filepath.Join(t.TempDir(), "st")
	out, calls, err := run(dir, "ST_DOMAIN=*.ST.Example.test.")
	if err != nil || !strings.Contains(out, "LINK") || !strings.Contains(calls, "compose up -d") {
		t.Fatalf("install: %v\n%s\n%s", err, out, calls)
	}
	env, _ := os.ReadFile(filepath.Join(dir, ".env"))
	compose, _ := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
	if !strings.Contains(string(env), "\nST_DOMAIN=st.example.test\n") || !strings.Contains(string(compose), "${ST_DOMAIN:?") {
		t.Fatalf("files:\n%s\n%s", env, compose)
	}

	for _, c := range []struct{ name, dir, env, want string }{
		{"an existing installation", dir, "ST_DOMAIN=st.example.test", "installed here already"},
		{"no DNS record", "", "ST_DOMAIN=missing.test", "has no address yet"},
		{"a bad name", "", "ST_DOMAIN=not a domain", "is not a domain name"},
		{"a busy port", "", "BUSY=443", "port 443 is in use"},
	} {
		d := c.dir
		if d == "" {
			d = filepath.Join(t.TempDir(), "st")
		}
		out, calls, err := run(d, c.env)
		if err == nil || !strings.Contains(out, c.want) || strings.Contains(calls, "up -d") {
			t.Errorf("%s: %v\n%s", c.name, err, out)
		}
		if _, err := os.Stat(d); c.dir == "" && err == nil {
			t.Errorf("%s: left files behind", c.name)
		}
	}
	// Behind NAT the address differs: that takes a yes.
	if out, _, err := run(filepath.Join(t.TempDir(), "st"), "ST_DOMAIN=nat.test", "ST_YES=1"); err != nil || !strings.Contains(out, "198.51.100.9") {
		t.Errorf("behind NAT: %v\n%s", err, out)
	}
}
