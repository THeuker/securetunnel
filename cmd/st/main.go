// Command st is the SecureTunnel proof of concept: one binary that runs the
// edge, the connector, or the development certificate authority.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
)

const usage = `SecureTunnel proof of concept

Usage:
  st edge      -config edge.yaml        run the public edge
  st connector -config connector.yaml   run a connector inside a private network
  st pki init      -dir pki                         create a development CA
  st pki connector -dir pki -site home -name nas    issue a connector certificate
  st pki server    -dir pki -host edge.example.com  issue an edge server certificate

Add -debug to edge or connector for verbose logs.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "edge":
		err = runEdge(os.Args[2:])
	case "connector":
		err = runConnector(os.Args[2:])
	case "pki":
		err = runPKI(os.Args[2:])
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func logger(debug bool) *slog.Logger {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func runEdge(args []string) error {
	fs := flag.NewFlagSet("edge", flag.ExitOnError)
	cfgPath := fs.String("config", "edge.yaml", "config file")
	debug := fs.Bool("debug", false, "verbose logs")
	_ = fs.Parse(args)
	cfg, err := edge.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	e, err := edge.New(cfg, logger(*debug))
	if err != nil {
		return err
	}
	ctx, cancel := signalContext()
	defer cancel()
	return e.Run(ctx)
}

func runConnector(args []string) error {
	fs := flag.NewFlagSet("connector", flag.ExitOnError)
	cfgPath := fs.String("config", "connector.yaml", "config file")
	debug := fs.Bool("debug", false, "verbose logs")
	_ = fs.Parse(args)
	cfg, err := connector.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	c, err := connector.New(cfg, logger(*debug))
	if err != nil {
		return err
	}
	ctx, cancel := signalContext()
	defer cancel()
	if err := c.Run(ctx); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func runPKI(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("pki needs a subcommand: init, connector or server")
	}
	fs := flag.NewFlagSet("pki "+args[0], flag.ExitOnError)
	dir := fs.String("dir", "pki", "directory holding ca.crt and ca.key")
	site := fs.String("site", "", "site name (connector)")
	name := fs.String("name", "", "connector name (connector)")
	validity := fs.Duration("validity", 365*24*time.Hour, "certificate lifetime")
	var hosts multiFlag
	fs.Var(&hosts, "host", "DNS name or IP for a server certificate (repeatable)")
	_ = fs.Parse(args[1:])

	caCrt, caKey := filepath.Join(*dir, "ca.crt"), filepath.Join(*dir, "ca.key")
	switch args[0] {
	case "init":
		if _, err := os.Stat(caKey); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite the CA", caKey)
		}
		ca, err := pki.NewCA("SecureTunnel development CA")
		if err != nil {
			return err
		}
		keyPEM, err := ca.KeyPEM()
		if err != nil {
			return err
		}
		if err := pki.WritePair(*dir, "ca", ca.CertPEM, keyPEM); err != nil {
			return err
		}
		fmt.Printf("wrote %s and %s\n", caCrt, caKey)
	case "connector":
		ca, err := pki.LoadCA(caCrt, caKey)
		if err != nil {
			return err
		}
		certPEM, keyPEM, err := ca.IssueConnector(*site, *name, *validity)
		if err != nil {
			return err
		}
		base := "connector-" + *site + "-" + *name
		if err := pki.WritePair(*dir, base, certPEM, keyPEM); err != nil {
			return err
		}
		fmt.Printf("wrote %s.crt and %s.key\n", filepath.Join(*dir, base), filepath.Join(*dir, base))
	case "server":
		ca, err := pki.LoadCA(caCrt, caKey)
		if err != nil {
			return err
		}
		certPEM, keyPEM, err := ca.IssueServer(hosts, *validity)
		if err != nil {
			return err
		}
		if err := pki.WritePair(*dir, "server", certPEM, keyPEM); err != nil {
			return err
		}
		fmt.Printf("wrote %s.crt and %s.key for %s\n", filepath.Join(*dir, "server"), filepath.Join(*dir, "server"), hosts.String())
	default:
		return fmt.Errorf("unknown pki subcommand %q", args[0])
	}
	return nil
}
