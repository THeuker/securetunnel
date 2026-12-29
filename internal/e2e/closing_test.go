package e2e

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// byteApp speaks no protocol in particular, and counts its connections. What
// it does depends on the first line it gets.
type byteApp struct {
	addr        string
	open, total atomic.Int64
}

func newByteApp(t *testing.T) *byteApp {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	a := &byteApp{addr: l.Addr().String()}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			a.open.Add(1)
			a.total.Add(1)
			go func() {
				defer a.open.Add(-1)
				defer c.Close()
				a.serve(c)
			}()
		}
	}()
	return a
}

func (a *byteApp) serve(c net.Conn) {
	r := bufio.NewReader(c)
	first, _ := r.ReadString('\n')
	switch {
	case strings.Contains(first, "download"): // without end
		if strings.Contains(first, "HTTP/") {
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 1000000000000\r\n\r\n")
		}
		for b := make([]byte, 32<<10); ; {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	default: // sends back what it got, once that is complete
		b, _ := io.ReadAll(r)
		_, _ = c.Write(b)
	}
}

// Both kinds of tunnel must pass on that a client has sent everything, and
// must not keep connections of clients that left.
func TestClosingOverEachTransport(t *testing.T) {
	const wait = 2 * time.Second
	for _, transport := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
		start := func(t *testing.T) (*byteApp, *env, func(first string) *net.TCPConn) {
			t.Parallel()
			a := newByteApp(t)
			v := newEnv(t, []edge.Route{
				{Name: "raw", Type: "tcp", Listen: "127.0.0.1:0", Site: "home", Target: a.addr},
				{Name: "web", Hostname: "web.test", Site: "home", Target: a.addr},
			}, true)
			v.startConnector(connOpts{site: "home", name: "c1", transport: transport, allow: []string{a.addr}, goneAfter: wait}, true)
			return a, v, func(first string) *net.TCPConn {
				c, err := net.Dial("tcp", v.edge.Addrs().TCP["raw"])
				if err != nil {
					t.Error(err)
					return nil
				}
				t.Cleanup(func() { c.Close() })
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				_, _ = io.WriteString(c, first+"\n")
				return c.(*net.TCPConn)
			}
		}
		closed := func(t *testing.T, a *byteApp) {
			t.Helper()
			eventually(t, "the app's connections to close", func() bool { return a.total.Load() > 0 && a.open.Load() == 0 })
		}
		t.Run("own connections over "+transport, func(t *testing.T) {
			a, _, dial := start(t)
			var wg sync.WaitGroup
			for range 50 {
				wg.Go(func() {
					if c := dial("hi"); c != nil {
						_ = c.CloseWrite()
						_, _ = io.Copy(io.Discard, c)
					}
				})
			}
			wg.Wait()
			if n := a.total.Load(); n != 50 {
				t.Errorf("%d connections to the app for 50 clients", n)
			}
			closed(t, a)
		})
		t.Run("answer after the end over "+transport, func(t *testing.T) {
			a, _, dial := start(t)
			c := dial("hi")
			const size = 6 << 20
			_, _ = c.Write(make([]byte, size))
			_ = c.CloseWrite()
			// Reading takes longer than a client may be stuck, but goes on.
			var got int64
			for range 12 {
				time.Sleep(wait / 8)
				n, _ := io.CopyN(io.Discard, c, size/12)
				got += n
			}
			n, err := io.Copy(io.Discard, c)
			if got += n; got != size || err != nil {
				t.Errorf("%d of %d bytes: %v", got, size, err)
			}
			closed(t, a)
		})
		t.Run("cancelled download over "+transport, func(t *testing.T) {
			a, _, dial := start(t)
			c := dial("download")
			_, _ = io.ReadFull(c, make([]byte, 100))
			c.Close()
			closed(t, a)
		})
		t.Run("cancelled web download over "+transport, func(t *testing.T) {
			a, v, _ := start(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://web.test/download", nil)
			resp, err := v.client(true).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadFull(resp.Body, make([]byte, 100))
			cancel()
			resp.Body.Close()
			closed(t, a)
		})
	}
}
