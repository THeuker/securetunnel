package e2e

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/edge"
)

// udpEcho is a UDP server that sends back what it gets, after "echo ".
func udpEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if n == 0 && err != nil {
				if strings.Contains(err.Error(), "closed") {
					return
				}
				continue
			}
			_, _ = pc.WriteTo(append([]byte("echo "), buf[:n]...), from)
		}
	}()
	return pc.LocalAddr().String()
}

// freeUDPPort returns a port that is free for UDP and for TCP.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	for range 50 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		pc.Close()
		if err == nil {
			ln.Close()
			return port
		}
		t.Logf("port %d is free for UDP only: %v", port, err)
	}
	t.Fatal("no port is free for both")
	return 0
}

func udpDial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// ask sends a packet and reports whether its echo comes back.
func ask(c net.Conn, msg []byte, wait time.Duration) bool {
	if _, err := c.Write(msg); err != nil {
		return false
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return false
		}
		if bytes.Equal(buf[:n], append([]byte("echo "), msg...)) {
			return true
		}
	}
}

func TestUDPRoute(t *testing.T) {
	for _, transport := range []string{"quic", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			target := udpEcho(t)
			v := newEnv(t, []edge.Route{
				{Name: "echo", Type: "udp", Listen: "127.0.0.1:0", Site: "home", Target: target},
				{Name: "other", Type: "udp", Listen: "127.0.0.1:0", Site: "home", Target: udpEcho(t)},
			}, true)
			// Allowing TCP to an address does not allow UDP.
			v.startConnector(connOpts{site: "home", name: "c1", transport: transport, allow: []string{"udp/" + target, v.edge.Addrs().UDP["other"]}}, true)
			a, b := udpDial(t, v.edge.Addrs().UDP["echo"]), udpDial(t, v.edge.Addrs().UDP["echo"])
			// The large ones do not fit in a QUIC datagram.
			for _, size := range []int{1, 0, 100, 1200, 1400, 9000, 60000, 5} {
				for i, c := range []net.Conn{a, b} {
					msg := bytes.Repeat([]byte{byte('a' + i)}, size)
					eventually(t, fmt.Sprintf("%d bytes back to client %d", size, i), func() bool { return ask(c, msg, time.Second) })
				}
			}
			if ask(udpDial(t, v.edge.Addrs().UDP["other"]), []byte("x"), 3*time.Second) {
				t.Error("a target that is not on the allowlist for UDP answered")
			}
		})
	}
}

func TestUDPResources(t *testing.T) {
	cp := newCP(t, true)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	const path = "/v1/orgs/acme/resources"
	echo, port := udpEcho(t), freeUDPPort(t)
	res := api.Resource{Name: "vpn", Type: "udp", Access: "public", ListenPort: port, Site: "home", Target: echo}
	for name, change := range map[string]func(*api.Resource){
		"sign-in":            func(r *api.Resource) { r.Access = "sso" },
		"sign-in by default": func(r *api.Resource) { r.Access = "" },
		"no port":            func(r *api.Resource) { r.ListenPort = 0 },
		"the tunnels' port":  func(r *api.Resource) { r.ListenPort = 443 },
		"a hostname":         func(r *api.Resource) { r.Hostname = "vpn.acme.test" },
		"a list of people":   func(r *api.Resource) { r.AllowEmails = []string{"a@b.test"} },
	} {
		bad := res
		change(&bad)
		if st := cp.call("POST", path, bad, nil); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	cp.mustCall("POST", path, res, nil, 201)
	var check api.ResourceCheck
	cp.mustCall("POST", path+"/vpn/check", nil, &check, 200)
	if check.Result != api.CheckNoConnector {
		t.Errorf("without a connector: %+v", check)
	}
	cp.enrollConnector("acme", "home", "c1", cp.edge)

	c := udpDial(t, fmt.Sprintf("127.0.0.1:%d", port))
	eventually(t, "the echo", func() bool { return ask(c, []byte("hello"), time.Second) })
	cp.mustCall("POST", path+"/vpn/check", nil, &check, 200)
	if check.Result != api.CheckUDP {
		t.Errorf("check: %+v", check)
	}
	// TCP and UDP can use the same number, but not two UDP resources.
	second := res
	second.Name = "second"
	cp.mustCall("POST", path, second, nil, 409)
	cp.mustCall("POST", path, api.Resource{Name: "tcp", Type: "tcp", Access: "public", ListenPort: port, Site: "home", Target: echoTarget(t)}, nil, 201)
	eventually(t, "TCP on the same port", func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			return false
		}
		c.Close()
		return true
	})
	if !ask(c, []byte("still there"), 2*time.Second) {
		t.Error("another resource broke the UDP one")
	}

	// A change of who may reach it holds for clients that are there already.
	res.AllowIPs = []string{"192.0.2.1"}
	cp.mustCall("PUT", path+"/vpn", res, nil, 200)
	eventually(t, "the address to be refused", func() bool { return !ask(c, []byte("x"), 300*time.Millisecond) })
	res.AllowIPs, res.ListenPort = []string{"127.0.0.0/8"}, freeUDPPort(t)
	cp.mustCall("PUT", path+"/vpn", res, nil, 200)
	c = udpDial(t, fmt.Sprintf("127.0.0.1:%d", res.ListenPort))
	eventually(t, "the new port", func() bool { return ask(c, []byte("moved"), time.Second) })

	var list []api.Resource
	cp.mustCall("GET", path, nil, &list, 200)
	for _, r := range list {
		if r.Name == "vpn" && (r.Type != "udp" || r.ListenPort != res.ListenPort) {
			t.Errorf("%+v", r)
		}
	}
	cp.mustCall("DELETE", path+"/vpn", nil, nil, 204)
	eventually(t, "the port to close", func() bool { return !ask(c, []byte("x"), 300*time.Millisecond) })
}

// Edges before UDP refuse a config with a type they do not know.
func TestUDPIsApartInEdgeConfig(t *testing.T) {
	cp := newCP(t, false)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "vpn", Type: "udp", Access: "public", ListenPort: 51820, Site: "home", Target: "a:1"}, nil, 201)
	cfg, err := cp.srv.EdgeConfig(t.Context())
	if err != nil || len(cfg.Routes) != 0 || len(cfg.UDPRoutes) != 1 {
		t.Fatalf("%+v %v", cfg, err)
	}
}
