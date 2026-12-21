package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/access"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

const accessUsage = "usage: st access login|logout|tcp HOST [flags]"

func runAccess(args []string) error {
	if len(args) == 0 {
		return errors.New(accessUsage)
	}
	cmd := args[0]
	fs := flag.NewFlagSet("access "+cmd, flag.ExitOnError)
	caFile := fs.String("ca-file", os.Getenv("ST_CA_FILE"), "PEM file of a private CA the edge's certificate chains to (ST_CA_FILE)")
	var listen, svc *string
	if cmd == "tcp" {
		listen = fs.String("listen", "", "accept local connections on this address, e.g. 127.0.0.1:2222, instead of using stdin and stdout")
		svc = fs.String("service-token", os.Getenv("ST_SERVICE_TOKEN"), "use this service token instead of signing in (ST_SERVICE_TOKEN)")
	}
	// Flags may come before or after HOST.
	_ = fs.Parse(args[1:])
	if fs.NArg() < 1 {
		return errors.New(accessUsage)
	}
	host := fs.Arg(0)
	_ = fs.Parse(fs.Args()[1:])
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected %q: %s", fs.Arg(0), accessUsage)
	}
	t, err := access.ParseTarget(host)
	if err != nil {
		return err
	}
	tlsCfg := &tls.Config{}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		tlsCfg.RootCAs = x509.NewCertPool()
		if !tlsCfg.RootCAs.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s: no certificates", *caFile)
		}
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}

	switch cmd {
	case "login":
		_, err := accessLogin(t, client)
		return err
	case "logout":
		tok, err := access.RemoveToken(t.Host)
		if err != nil {
			return err
		}
		if tok == "" {
			fmt.Fprintln(os.Stderr, "Not signed in to "+t.Host+".")
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := access.Logout(ctx, t, client, tok); err != nil {
			return fmt.Errorf("forgot the token, but the edge did not end the session: %w", err)
		}
		fmt.Fprintln(os.Stderr, "Signed out of "+t.Host+".")
		return nil
	case "tcp":
		return accessTCP(t, client, tlsCfg, *listen, *svc)
	}
	return errors.New(accessUsage)
}

// accessLogin signs in through the browser and saves the token. Messages go
// to stderr: stdout may be an SSH connection.
func accessLogin(t access.Target, client *http.Client) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, err := access.Login(ctx, t, client, func(u string) error {
		fmt.Fprintln(os.Stderr, "Opening the browser to sign in to "+t.Host+". If it does not open, visit:")
		fmt.Fprintln(os.Stderr, "  "+u)
		_ = openBrowser(u)
		return nil
	})
	if err != nil {
		return "", err
	}
	if err := access.SaveToken(t.Host, r); err != nil {
		return "", err
	}
	fmt.Fprintf(os.Stderr, "Signed in to %s until %s.\n", t.Host, r.ExpiresAt.Local().Format(time.DateTime))
	return r.Token, nil
}

func accessTCP(t access.Target, client *http.Client, tlsCfg *tls.Config, listen, svc string) error {
	var mu sync.Mutex // one browser sign-in at a time
	dial := func(ctx context.Context) (net.Conn, error) {
		d := access.Dialer{Target: t, ServiceToken: svc, TLS: tlsCfg}
		if svc == "" {
			d.Token, _ = access.LoadToken(t.Host)
		}
		c, err := d.Dial(ctx)
		if svc != "" || !errors.Is(err, access.ErrSignInRequired) {
			return c, err
		}
		mu.Lock()
		defer mu.Unlock()
		// Another connection may have signed in meanwhile.
		if tok, ok := access.LoadToken(t.Host); ok && tok != d.Token {
			d.Token = tok
		} else if d.Token, err = accessLogin(t, client); err != nil {
			return nil, err
		}
		return d.Dial(ctx)
	}

	ctx, stop := signalContext()
	defer stop()
	if listen == "" {
		c, err := dial(ctx)
		if err != nil {
			return err
		}
		defer c.Close()
		go func() {
			_, _ = io.Copy(c, os.Stdin)
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		_, err = io.Copy(os.Stdout, c)
		return err
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	if svc == "" {
		if _, ok := access.LoadToken(t.Host); !ok {
			if _, err := accessLogin(t, client); err != nil {
				return err
			}
		}
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	fmt.Fprintf(os.Stderr, "Forwarding %s to %s. Press Ctrl+C to stop.\n", ln.Addr(), t.Host)
	for {
		local, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			dctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			remote, err := dial(dctx)
			cancel()
			if err != nil {
				fmt.Fprintln(os.Stderr, "connection refused:", err)
				local.Close()
				return
			}
			tunnel.Pipe(local, remote)
		}()
	}
}
