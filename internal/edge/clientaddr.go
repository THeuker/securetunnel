package edge

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The edge sees the address of whatever connects to it. Behind a load
// balancer or proxy, that is the proxy, not the browser. Two settings fix
// this, both limited to proxies listed in trusted_proxies:
//
//   - X-Forwarded-For, from L7 proxies: the client is the rightmost hop
//     that is not itself a trusted proxy.
//   - PROXY protocol v1/v2, from L4 load balancers (proxy_protocol: true):
//     the header the balancer puts in front of each TCP connection. Trusted
//     sources must send it; anyone else connects directly without one.
//
// The client address then feeds policies, logs, X-Forwarded-For to apps and
// the control plane.

type trustedNets []netip.Prefix

func parseTrusted(list []string) (trustedNets, error) {
	var out trustedNets
	for _, s := range list {
		p, err := parsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: %q is not an address or CIDR", s)
		}
		out = append(out, p)
	}
	return out, nil
}

// parsePrefix reads an address or a CIDR; an address is a /32 or /128.
func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (t trustedNets) contains(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range t {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func addrOf(remote string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// clientFromForwarded walks X-Forwarded-For from the right while the hop
// is a trusted proxy, and returns the first hop that is not.
func (t trustedNets) clientFromForwarded(peer netip.Addr, h http.Header) netip.Addr {
	if !t.contains(peer) {
		return peer
	}
	var hops []string
	for _, v := range h.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break // malformed: stop at the last address we could trust
		}
		client = a.Unmap()
		if !t.contains(client) {
			break
		}
	}
	return client
}

// realClient rewrites RemoteAddr to the client's address before anything
// else looks at the request.
func (e *Edge) realClient(next http.Handler) http.Handler {
	if len(e.trusted) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if ap, ok := addrOf(req.RemoteAddr); ok {
			if c := e.trusted.clientFromForwarded(ap.Addr(), req.Header); c != ap.Addr() {
				r2 := new(http.Request)
				*r2 = *req
				r2.RemoteAddr = netip.AddrPortFrom(c, 0).String()
				req = r2
			}
		}
		next.ServeHTTP(w, req)
	})
}

// proxyListener reads PROXY protocol headers from trusted sources.
type proxyListener struct {
	net.Listener
	trusted trustedNets
}

func (e *Edge) listen(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil || !e.cfg.ProxyProtocol {
		return ln, err
	}
	return &proxyListener{Listener: ln, trusted: e.trusted}, nil
}

func (l *proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	ap, ok := addrOf(c.RemoteAddr().String())
	if !ok || !l.trusted.contains(ap.Addr()) {
		return c, nil
	}
	// The header is read on first use, in the connection's own goroutine,
	// so a slow sender cannot stall Accept.
	return &proxyConn{Conn: c, r: bufio.NewReaderSize(c, 256)}, nil
}

type proxyConn struct {
	net.Conn
	r      *bufio.Reader
	once   sync.Once
	remote net.Addr
	err    error
}

// handshake reads the PROXY header. Callers that set deadlines must call
// it (or RemoteAddr) first, because it sets and clears its own.
func (c *proxyConn) handshake() error {
	c.once.Do(func() {
		_ = c.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		c.remote, c.err = readProxyHeader(c.r)
		_ = c.Conn.SetReadDeadline(time.Time{})
		if c.err != nil {
			c.err = fmt.Errorf("proxy protocol from %s: %w", c.Conn.RemoteAddr(), c.err)
			c.Conn.Close()
		}
		if c.remote == nil {
			c.remote = c.Conn.RemoteAddr() // LOCAL command, such as a health check
		}
	})
	return c.err
}

func (c *proxyConn) Read(b []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	return c.r.Read(b)
}

func (c *proxyConn) RemoteAddr() net.Addr {
	_ = c.handshake()
	return c.remote
}

var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

// readProxyHeader returns the original source address, or nil for a v2
// LOCAL command.
func readProxyHeader(r *bufio.Reader) (net.Addr, error) {
	if sig, err := r.Peek(len(proxyV2Sig)); err == nil && bytes.Equal(sig, proxyV2Sig) {
		return readProxyV2(r)
	}
	if p, err := r.Peek(6); err != nil || string(p) != "PROXY " {
		return nil, errors.New("missing PROXY protocol header")
	}
	// v1: one line of at most 107 bytes.
	var line []byte
	for len(line) < 107 {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	s, ok := strings.CutSuffix(string(line), "\r\n")
	if !ok {
		return nil, errors.New("PROXY v1 line not terminated")
	}
	f := strings.Split(s, " ")
	if len(f) >= 2 && f[1] == "UNKNOWN" {
		return nil, nil
	}
	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return nil, errors.New("malformed PROXY v1 line")
	}
	src, err := netip.ParseAddr(f[2])
	if err != nil || (f[1] == "TCP4") != src.Is4() {
		return nil, errors.New("malformed PROXY v1 source address")
	}
	port, err := strconv.ParseUint(f[4], 10, 16)
	if err != nil {
		return nil, errors.New("malformed PROXY v1 source port")
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, uint16(port))), nil
}

func readProxyV2(r *bufio.Reader) (net.Addr, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[12]>>4 != 2 {
		return nil, errors.New("unsupported PROXY protocol version")
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[14:16]))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	switch hdr[12] & 0x0f {
	case 0: // LOCAL
		return nil, nil
	case 1: // PROXY
	default:
		return nil, errors.New("unsupported PROXY v2 command")
	}
	switch hdr[13] {
	case 0x11: // TCP over IPv4
		if len(body) < 12 {
			return nil, errors.New("short PROXY v2 IPv4 addresses")
		}
		src := netip.AddrFrom4([4]byte(body[0:4]))
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[8:10]))), nil
	case 0x21: // TCP over IPv6
		if len(body) < 36 {
			return nil, errors.New("short PROXY v2 IPv6 addresses")
		}
		src := netip.AddrFrom16([16]byte(body[0:16])).Unmap()
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[32:34]))), nil
	default:
		return nil, nil // other families: keep the balancer's address
	}
}
