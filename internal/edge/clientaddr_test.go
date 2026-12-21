package edge

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func mustTrusted(t *testing.T, s ...string) trustedNets {
	t.Helper()
	n, err := parseTrusted(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestForwardedFor(t *testing.T) {
	tr := mustTrusted(t, "10.0.0.0/8", "192.0.2.1")
	cases := []struct {
		peer string
		xff  []string
		want string
	}{
		{"203.0.113.9", []string{"1.1.1.1"}, "203.0.113.9"},               // untrusted peer: header ignored
		{"10.0.0.5", nil, "10.0.0.5"},                                     // trusted, no header
		{"10.0.0.5", []string{"1.1.1.1"}, "1.1.1.1"},                      // one proxy
		{"10.0.0.5", []string{"6.6.6.6, 1.1.1.1, 192.0.2.1"}, "1.1.1.1"},  // spoofed left part skipped
		{"10.0.0.5", []string{"6.6.6.6", "1.1.1.1, 10.2.2.2"}, "1.1.1.1"}, // several header lines
		{"10.0.0.5", []string{"6.6.6.6, junk, 10.2.2.2"}, "10.2.2.2"},     // stop at garbage
		{"10.0.0.5", []string{"::ffff:198.51.100.4"}, "198.51.100.4"},     // mapped IPv4
		{"::ffff:10.0.0.5", []string{"2001:db8::1"}, "2001:db8::1"},       // mapped trusted peer
		{"10.0.0.5", []string{"10.9.9.9, 10.8.8.8"}, "10.9.9.9"},          // all trusted: leftmost
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.xff {
			h.Add("X-Forwarded-For", v)
		}
		got := tr.clientFromForwarded(netip.MustParseAddr(c.peer).Unmap(), h)
		if got.String() != c.want {
			t.Errorf("peer %s xff %q: %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
	if _, err := parseTrusted([]string{"nope"}); err == nil {
		t.Fatal("accepted a bad entry")
	}
}

func TestRealClientRewritesRemoteAddr(t *testing.T) {
	e := &Edge{trusted: mustTrusted(t, "127.0.0.1")}
	var seen string
	h := e.realClient(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.RemoteAddr }))
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "198.51.100.7:0" {
		t.Fatalf("RemoteAddr %q", seen)
	}
}

func v2Header(cmd byte, src netip.AddrPort) []byte {
	b := append([]byte{}, proxyV2Sig...)
	if src.Addr().Is4() {
		b = append(b, 0x20|cmd, 0x11, 0, 12)
		a := src.Addr().As4()
		b = append(b, a[:]...)
		b = append(b, 192, 0, 2, 50)
	} else {
		b = append(b, 0x20|cmd, 0x21, 0, 36)
		a := src.Addr().As16()
		b = append(b, a[:]...)
		b = append(b, make([]byte, 16)...)
	}
	b = binary.BigEndian.AppendUint16(b, src.Port())
	return binary.BigEndian.AppendUint16(b, 443)
}

func TestReadProxyHeader(t *testing.T) {
	ok := map[string]struct {
		in   string
		want string
	}{
		"v1 tcp4":    {"PROXY TCP4 198.51.100.7 192.0.2.1 40000 443\r\nrest", "198.51.100.7:40000"},
		"v1 tcp6":    {"PROXY TCP6 2001:db8::7 2001:db8::1 40000 443\r\nrest", "[2001:db8::7]:40000"},
		"v1 unknown": {"PROXY UNKNOWN\r\nrest", ""},
		"v2 tcp4":    {string(v2Header(1, netip.MustParseAddrPort("198.51.100.7:40000"))) + "rest", "198.51.100.7:40000"},
		"v2 tcp6":    {string(v2Header(1, netip.MustParseAddrPort("[2001:db8::7]:40000"))) + "rest", "[2001:db8::7]:40000"},
		"v2 local":   {string(v2Header(0, netip.MustParseAddrPort("198.51.100.7:40000"))) + "rest", ""},
	}
	for name, c := range ok {
		r := bufio.NewReader(strings.NewReader(c.in))
		addr, err := readProxyHeader(r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := ""
		if addr != nil {
			got = addr.String()
		}
		rest, _ := io.ReadAll(r)
		if got != c.want || string(rest) != "rest" {
			t.Errorf("%s: %q rest %q", name, got, rest)
		}
	}
	bad := map[string]string{
		"none":           "GET / HTTP/1.1\r\n\r\n",
		"v1 no CRLF":     "PROXY TCP4 198.51.100.7 192.0.2.1 40000 443\n",
		"v1 family":      "PROXY TCP4 2001:db8::7 192.0.2.1 40000 443\r\n",
		"v1 port":        "PROXY TCP4 198.51.100.7 192.0.2.1 99999 443\r\n",
		"v1 too long":    "PROXY TCP4 " + strings.Repeat("1", 200) + "\r\n",
		"v2 short":       string(proxyV2Sig) + "\x21\x11\x00\x0c\x01",
		"v2 bad version": string(proxyV2Sig) + "\x11\x11\x00\x00",
	}
	for name, in := range bad {
		if _, err := readProxyHeader(bufio.NewReader(strings.NewReader(in))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestProxyListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pl := &proxyListener{Listener: ln, trusted: mustTrusted(t, "127.0.0.1")}

	send := func(data string) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		go func() { c.Write([]byte(data)); time.Sleep(200 * time.Millisecond); c.Close() }()
	}
	send("PROXY TCP4 198.51.100.7 192.0.2.1 40000 443\r\nhello")
	c, err := pl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if c.RemoteAddr().String() != "198.51.100.7:40000" {
		t.Fatalf("remote %s", c.RemoteAddr())
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatalf("payload %q %v", b, err)
	}
	c.Close()

	// A trusted source without a header is refused.
	send("hello")
	c, err = pl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(b); err == nil {
		t.Fatal("read succeeded without a PROXY header")
	}
	c.Close()

	// Untrusted sources are not parsed at all.
	pl.trusted = mustTrusted(t, "10.0.0.0/8")
	send("PROXY TCP4 198.51.100.7 192.0.2.1 40000 443\r\n")
	c, err = pl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.(*proxyConn); ok || !strings.HasPrefix(c.RemoteAddr().String(), "127.0.0.1:") {
		t.Fatalf("untrusted source parsed: %T %s", c, c.RemoteAddr())
	}
	c.Close()
}
