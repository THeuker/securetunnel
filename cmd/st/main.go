// Command st is SecureTunnel: one binary that runs the control plane, the
// edge, the connector, an admin client, and a development CA.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
)

const usage = `SecureTunnel

Usage:
  st server    -config server.yaml        run the control plane (optionally with an embedded edge)
  st edge      -config edge.yaml          run a public edge
  st connector -config connector.yaml     run a connector inside a private network
  st connector -state-dir DIR             run an enrolled connector without a config file

  st edge enroll      -server URL -token TOKEN -ca-sha256 PIN -dir DIR
  st connector enroll -server URL -token TOKEN -ca-sha256 PIN -dir DIR

  st admin [-server URL] [-token-file FILE] [-ca-sha256 PIN] METHOD PATH [JSON]
      call the admin API, e.g.  st admin POST /v1/orgs '{"slug":"acme","name":"Acme"}'
      defaults: ST_SERVER, ST_TOKEN or ST_TOKEN_FILE, ST_CA_SHA256

  st pki init      -dir pki                         create a development CA (static configs)
  st pki connector -dir pki -site home -name nas    issue a connector certificate
  st pki server    -dir pki -host edge.example.com  issue an edge server certificate

Add -debug to server, edge or connector for verbose logs.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "server":
		err = runServer(args)
	case "edge":
		if len(args) > 0 && args[0] == "enroll" {
			err = runEnroll("edge", args[1:])
		} else {
			err = runEdge(args)
		}
	case "connector":
		if len(args) > 0 && args[0] == "enroll" {
			err = runEnroll("connector", args[1:])
		} else {
			err = runConnector(args)
		}
	case "admin":
		err = runAdmin(args)
	case "pki":
		err = runPKI(args)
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

func decodeYAML(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// serverFile is server.yaml: the control plane, plus an optional edge that
// runs in the same process and takes its config directly.
type serverFile struct {
	controlplane.Config `yaml:",inline"`
	Edge                *edge.Config `yaml:"edge"`
}

func runServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	cfgPath := fs.String("config", "server.yaml", "config file")
	debug := fs.Bool("debug", false, "verbose logs")
	_ = fs.Parse(args)
	var f serverFile
	if err := decodeYAML(*cfgPath, &f); err != nil {
		return err
	}
	log := logger(*debug)
	srv, err := controlplane.Open(f.Config, log.With("component", "controlplane"))
	if err != nil {
		return err
	}
	defer srv.Close()
	if srv.AdminTokenFile != "" {
		fmt.Fprintf(os.Stderr, "\nAdmin API token written to %s\nControl plane CA pin (ca-sha256): %s\n\n", srv.AdminTokenFile, srv.CAPin())
	}
	if err := srv.Start(); err != nil {
		return err
	}
	ctx, cancel := signalContext()
	defer cancel()
	if f.Edge == nil {
		<-ctx.Done()
		return nil
	}
	ec := *f.Edge
	ec.ConnectorCAPool = srv.CAPool()
	ec.Auth, ec.SessionKey = srv, srv.SigningPublicKey()
	if ec.TLS.Mode == "internal" {
		ec.GetCertificate = srv.InternalCertificates()
	}
	if len(ec.Routes) > 0 || ec.StateDir != "" || ec.ConnectorCA != "" {
		return errors.New("embedded edge: routes, state_dir and connector_ca come from the control plane; remove them")
	}
	if err := ec.Validate(); err != nil {
		return fmt.Errorf("edge: %w", err)
	}
	e, err := edge.New(ec, log.With("component", "edge"))
	if err != nil {
		return err
	}
	if err := e.Start(ctx); err != nil {
		return err
	}
	defer e.Close()
	a := e.Addrs()
	log.Info("embedded edge listening", "https", a.HTTPS, "quic", a.QUIC, "http", a.HTTP)
	srv.WatchEdgeConfig(ctx, e.Apply)
	return nil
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
	log := logger(*debug)
	ctx, cancel := signalContext()
	defer cancel()
	if cfg.StateDir == "" {
		e, err := edge.New(cfg, log)
		if err != nil {
			return err
		}
		return e.Run(ctx)
	}

	ag, err := agent.Load(cfg.StateDir, log.With("component", "agent"))
	if err != nil {
		return err
	}
	if ag.State().Kind != pki.KindEdge {
		return fmt.Errorf("%s holds a %s identity, not an edge", cfg.StateDir, ag.State().Kind)
	}
	cfg.ConnectorCAPool = ag.CAPool()
	cfg.Auth, cfg.SessionKey = ag.AuthBackend(), ag.SigningKey()
	e, err := edge.New(cfg, log)
	if err != nil {
		return err
	}
	if err := e.Start(ctx); err != nil {
		return err
	}
	defer e.Close()
	a := e.Addrs()
	log.Info("edge listening", "name", ag.State().Name, "https", a.HTTPS, "quic", a.QUIC, "http", a.HTTP, "control_plane", ag.State().Server)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); ag.RunRenewal(ctx) }()
	go func() {
		defer wg.Done()
		ag.Watch(ctx, "/v1/edge/config", "edge-config.json", func(b []byte) (int64, error) {
			var c api.EdgeConfig
			if err := json.Unmarshal(b, &c); err != nil {
				return 0, err
			}
			return c.Version, e.Apply(c)
		})
	}()
	wg.Wait()
	return nil
}

func runConnector(args []string) error {
	fs := flag.NewFlagSet("connector", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file (default connector.yaml unless -state-dir is given)")
	stateDir := fs.String("state-dir", "", "enrolled state directory; enough on its own")
	debug := fs.Bool("debug", false, "verbose logs")
	_ = fs.Parse(args)
	var cfg connector.Config
	switch {
	case *cfgPath == "" && *stateDir != "":
		cfg.StateDir = *stateDir
	default:
		if *cfgPath == "" {
			*cfgPath = "connector.yaml"
		}
		var err error
		if cfg, err = connector.LoadConfig(*cfgPath); err != nil {
			return err
		}
		if *stateDir != "" {
			cfg.StateDir = *stateDir
		}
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

func runEnroll(kind string, args []string) error {
	fs := flag.NewFlagSet(kind+" enroll", flag.ExitOnError)
	server := fs.String("server", "", "control plane URL, e.g. https://cp.example.com:9443")
	token := fs.String("token", "", "one-time enrollment token (or ST_ENROLL_TOKEN)")
	pin := fs.String("ca-sha256", "", "control plane CA pin printed with the token")
	dir := fs.String("dir", "", "state directory to write")
	_ = fs.Parse(args)
	if *token == "" {
		*token = os.Getenv("ST_ENROLL_TOKEN")
	}
	if *server == "" || *token == "" || *pin == "" || *dir == "" {
		return errors.New("-server, -token, -ca-sha256 and -dir are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := agent.Enroll(ctx, *server, *token, *pin, *dir)
	if err != nil {
		return err
	}
	if st.Kind != kind {
		return fmt.Errorf("the token was for a %s, not a %s; %s holds a %s identity now", st.Kind, kind, *dir, st.Kind)
	}
	id := pki.Identity{Kind: st.Kind, Org: st.Org, Site: st.Site, Name: st.Name}
	fmt.Printf("enrolled %s %s; state in %s\n", st.Kind, id, *dir)
	if kind == "connector" {
		fmt.Printf("run it with: st connector -state-dir %s\n", *dir)
	} else {
		fmt.Printf("set state_dir: %s in edge.yaml and run: st edge -config edge.yaml\n", *dir)
	}
	return nil
}

func runAdmin(args []string) error {
	fs := flag.NewFlagSet("admin", flag.ExitOnError)
	server := fs.String("server", os.Getenv("ST_SERVER"), "control plane URL (ST_SERVER)")
	tokenFile := fs.String("token-file", os.Getenv("ST_TOKEN_FILE"), "file holding the admin token (ST_TOKEN_FILE); ST_TOKEN also works")
	pin := fs.String("ca-sha256", os.Getenv("ST_CA_SHA256"), "control plane CA pin (ST_CA_SHA256)")
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) < 2 || len(rest) > 3 {
		return errors.New("usage: st admin [flags] METHOD PATH [JSON]")
	}
	if *server == "" {
		*server = "https://localhost:9443"
	}
	token := os.Getenv("ST_TOKEN")
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	}
	if token == "" {
		return errors.New("no admin token: set -token-file, ST_TOKEN_FILE or ST_TOKEN")
	}
	if *pin == "" {
		return errors.New("no CA pin: set -ca-sha256 or ST_CA_SHA256 (printed by st server on first start)")
	}
	u, err := url.Parse(strings.TrimRight(*server, "/") + rest[1])
	if err != nil {
		return err
	}
	var body io.Reader
	if len(rest) == 3 {
		body = strings.NewReader(rest[2])
	}
	req, err := http.NewRequest(strings.ToUpper(rest[0]), u.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: agent.PinnedTLSConfig(*pin, u.Hostname())}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	var pretty bytes.Buffer
	if json.Indent(&pretty, out, "", "  ") == nil {
		out = pretty.Bytes()
	}
	os.Stdout.Write(out)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		fmt.Println()
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s", resp.Status)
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
	org := fs.String("org", pki.DefaultOrg, "organization (connector)")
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
		certPEM, keyPEM, err := ca.IssueConnector(*org, *site, *name, *validity)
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
