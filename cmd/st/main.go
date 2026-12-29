// Command st is SecureTunnel: one binary that runs the control plane, the
// edge, the connector, an admin client, and a development CA.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/THeuker/securetunnel/internal/adminlogin"
	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/remoteedge"
	"github.com/THeuker/securetunnel/internal/version"
)

const usage = `SecureTunnel

Usage:
  st server    -config server.yaml        run the control plane (optionally with an embedded edge);
                                          ST_DOMAIN=st.example.com can replace the file
  st edge      -config edge.yaml          run a public edge; -state-dir DIR for an enrolled one,
                                          which enrolls first if ST_ENROLL_TOKEN is set
  st connector -config connector.yaml     run a connector inside a private network
  st connector -state-dir DIR             run an enrolled connector without a config file
  st connector -state-dir DIR -server URL -ca-sha256 PIN  (token in ST_ENROLL_TOKEN)
      enroll on first start if DIR is empty, then run; later starts ignore the token

  st server setup-link -config server.yaml
      print a new one-time link to set the server up in the browser, or to
      repair staff sign-in once it is set up
  st server backup -config server.yaml -out FILE
      copy the database (with the CA and all keys) while the server runs
  st server restore -config server.yaml -from FILE
      with the server stopped: put a backup in place, setting the current database aside
  st server reset -config server.yaml
      erase everything and start over, as after installing; asks first, and
      keeps a copy of the database to undo it with, unless -no-copy

  st health URL                   check a /v1/health or /.st/health URL; for container health checks
  st health [-dir DIR]            check what runs from DIR (default .): a connector's tunnels, an edge, or the local control plane

  st edge enroll      -server URL -token TOKEN -ca-sha256 PIN -dir DIR
  st connector enroll -server URL -token TOKEN -ca-sha256 PIN -dir DIR

  st admin [-server URL] [-token-file FILE] [-ca-sha256 PIN] METHOD PATH [JSON]
      call the admin API, e.g.  st admin POST /v1/orgs '{"slug":"acme","name":"Acme"}'
  st admin login -console URL [-org SLUG]
      sign in through the console in a browser; later st admin calls use it
  st admin logout
      forget the saved sign-in
      defaults: ST_SERVER, ST_TOKEN or ST_TOKEN_FILE, ST_CA_SHA256

  st access login  HOST           sign in through the browser for a TCP resource behind sign-in
  st access tcp    HOST [-listen 127.0.0.1:2222]
      connect to it; without -listen it uses stdin and stdout, for SSH:
        ssh -o ProxyCommand="st access tcp %h" user@HOST
      -service-token TOKEN (ST_SERVICE_TOKEN) instead of signing in
  st access logout HOST           sign out and forget the saved token
      HOST may have :PORT when the edge is not on 443; -ca-file FILE (ST_CA_FILE)
      trusts a private CA

  st version                      print the version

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
		if len(args) > 0 && args[0] == "backup" {
			err = runBackup(args[1:])
		} else if len(args) > 0 && args[0] == "restore" {
			err = runRestore(args[1:])
		} else if len(args) > 0 && args[0] == "reset" {
			err = runReset(args[1:], os.Stdin)
		} else if len(args) > 0 && args[0] == "setup-link" {
			err = runSetupLink(args[1:])
		} else {
			err = runServer(args)
		}
	case "health":
		err = runHealth(args)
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
	case "access":
		err = runAccess(args)
	case "pki":
		err = runPKI(args)
	case "version", "-version", "--version":
		fmt.Println(version.Full())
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
	l := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	l.Info("securetunnel", "version", version.Get())
	return l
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
	log := logger(*debug)
	ctx, cancel := signalContext()
	defer cancel()
	return serve(ctx, *cfgPath, log)
}

// serve runs the server until ctx ends, starting it again after a reset.
func serve(ctx context.Context, cfgPath string, log *slog.Logger) error {
	for {
		f, err := loadServer(cfgPath)
		if err != nil {
			return err
		}
		if f.DataDir == "" {
			f.DataDir = "data"
		}
		if controlplane.ResetRequested(f.DataDir) {
			certs, names := certStorage(f)
			if err := controlplane.Reset(f.Config, certs, names, log.With("component", "controlplane")); err != nil {
				return err
			}
		}
		run, stop := context.WithCancel(ctx)
		err = serveOnce(run, stop, f, cfgPath, log)
		stop()
		if err != nil || ctx.Err() != nil {
			return err
		}
	}
}

// certStorage is where the embedded edge keeps certificates from ACME, and
// the edge's own name, or "" if it gets none.
func certStorage(f serverFile) (string, []string) {
	if f.Edge == nil {
		return "", nil
	}
	ec := *f.Edge
	if ec.TLS.Mode != "acme" {
		return "", nil
	}
	if ec.TLS.ACME.Storage == "" {
		ec.TLS.ACME.Storage = "data/certs" // edge.Config.Validate's default
	}
	return ec.TLS.ACME.Storage, []string{ec.Hostname}
}

// watchReset ends the running server once a reset is requested. It first
// takes everything down, and leaves a moment for remote edges to hear of it
// and for the console to get its answer.
func watchReset(ctx context.Context, stop func(), srv *controlplane.Server, dataDir string) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if controlplane.ResetRequested(dataDir) {
			srv.Retire(ctx)
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			stop()
			return
		}
	}
}

func serveOnce(ctx context.Context, stop func(), f serverFile, cfgPath string, log *slog.Logger) error {
	if f.Edge != nil {
		f.EmbeddedEdge = true
		f.EdgeSettings = api.EdgeSettings{TLSMode: f.Edge.TLS.Mode, ACMECA: f.Edge.TLS.ACME.CA, ACMEEmail: f.Edge.TLS.ACME.Email}
		f.CertStorage, _ = certStorage(f)
	}
	srv, err := controlplane.Open(f.Config, log.With("component", "controlplane"))
	if err != nil {
		return err
	}
	defer srv.Close()
	if srv.AdminTokenFile != "" {
		fmt.Fprintf(os.Stderr, "\nAdmin API token written to %s\nControl plane CA pin (ca-sha256): %s\n\n", srv.AdminTokenFile, srv.CAPin())
	}
	log.Info("control plane CA", "ca_sha256", srv.CAPin())
	if err := srv.Start(); err != nil {
		return err
	}
	if srv.SetupNeeded(context.Background()) {
		fmt.Fprint(os.Stderr, setupHint(cfgPath))
	}
	watching := make(chan struct{})
	go func() { watchReset(ctx, stop, srv, f.DataDir); close(watching) }()
	defer func() { stop(); <-watching }()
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
	srv.AddMetrics(e.WriteMetrics)
	srv.SetLocalEdge(e)
	srv.WatchEdgeConfig(ctx, e.Apply, func(ctx context.Context) error {
		return edge.Probe(ctx, e.Addrs().HTTPS, srv.EdgeHostname())
	})
	if !controlplane.ResetRequested(f.DataDir) {
		e.Drain()
	}
	return nil
}

func runEdge(args []string) error {
	fs := flag.NewFlagSet("edge", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file (default edge.yaml unless -state-dir is given)")
	stateDir := fs.String("state-dir", "", "enrolled state directory; enough on its own")
	server := fs.String("server", os.Getenv("ST_SERVER"), "with a token: control plane URL to enroll with if -state-dir is empty (or ST_SERVER)")
	token := fs.String("token", "", "one-time enrollment token, used only if -state-dir is empty (or ST_ENROLL_TOKEN)")
	pin := fs.String("ca-sha256", os.Getenv("ST_CA_SHA256"), "with a token: control plane CA pin (or ST_CA_SHA256)")
	debug := fs.Bool("debug", false, "verbose logs")
	_ = fs.Parse(args)
	if *token == "" {
		*token = os.Getenv("ST_ENROLL_TOKEN")
	}
	if *stateDir == "" && *token != "" {
		return errors.New("an enrollment token needs -state-dir, where the edge keeps what enrolling gives it")
	}
	if *cfgPath == "" && *stateDir == "" {
		*cfgPath = "edge.yaml"
	}
	cfg := remoteedge.Defaults(*stateDir)
	if *cfgPath != "" {
		var err error
		if cfg, err = edge.LoadConfig(*cfgPath); err != nil {
			return err
		}
		if *stateDir != "" {
			cfg.StateDir = *stateDir
		}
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
	if *stateDir != "" {
		if err := enrollIfNeeded(*stateDir, pki.KindEdge, *server, *token, *pin, log); err != nil {
			return err
		}
	}
	e, err := remoteedge.Start(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer e.Close()
	e.Wait()
	e.Drain()
	return nil
}

func runConnector(args []string) error {
	fs := flag.NewFlagSet("connector", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file (default connector.yaml unless -state-dir is given)")
	stateDir := fs.String("state-dir", "", "enrolled state directory; enough on its own")
	server := fs.String("server", os.Getenv("ST_SERVER"), "with a token: control plane URL to enroll with if -state-dir is empty (or ST_SERVER)")
	token := fs.String("token", "", "one-time enrollment token, used only if -state-dir is empty (or ST_ENROLL_TOKEN)")
	pin := fs.String("ca-sha256", os.Getenv("ST_CA_SHA256"), "with a token: control plane CA pin (or ST_CA_SHA256)")
	debug := fs.Bool("debug", false, "verbose logs")
	_ = fs.Parse(args)
	if *token == "" {
		*token = os.Getenv("ST_ENROLL_TOKEN")
	}
	log := logger(*debug)
	if *stateDir != "" {
		if err := enrollIfNeeded(*stateDir, pki.KindConnector, *server, *token, *pin, log); err != nil {
			return err
		}
	} else if *token != "" {
		return errors.New("an enrollment token needs -state-dir, where the connector keeps what enrolling gives it")
	}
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
	c, err := connector.New(cfg, log)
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

// enrollIfNeeded enrolls the connector or edge on its first start; see
// agent.EnsureEnrolled.
func enrollIfNeeded(dir, kind, server, token, pin string, log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	enrolled, err := agent.EnsureEnrolled(ctx, dir, kind, server, token, pin)
	switch {
	case err != nil:
		return err
	case enrolled:
		st, _ := agent.Load(dir, log)
		if st != nil {
			s := st.State()
			log.Info("enrolled", "identity", pki.Identity{Kind: s.Kind, Org: s.Org, Site: s.Site, Name: s.Name}.String(), "state_dir", dir)
		}
	case token != "":
		log.Info("already enrolled; the enrollment token is not needed", "state_dir", dir)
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
		fmt.Printf("run it with: st edge -state-dir %s\n", *dir)
	}
	return nil
}

func runAdmin(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "login":
			return runAdminLogin(args[1:])
		case "logout":
			if err := adminlogin.Remove(); err != nil {
				return err
			}
			fmt.Println("Signed out: removed the saved token.")
			return nil
		}
	}
	fs := flag.NewFlagSet("admin", flag.ExitOnError)
	server := fs.String("server", os.Getenv("ST_SERVER"), "control plane URL (ST_SERVER)")
	tokenFile := fs.String("token-file", os.Getenv("ST_TOKEN_FILE"), "file holding the admin token (ST_TOKEN_FILE); ST_TOKEN also works")
	pin := fs.String("ca-sha256", os.Getenv("ST_CA_SHA256"), "control plane CA pin (ST_CA_SHA256)")
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) < 2 || len(rest) > 3 {
		return errors.New("usage: st admin [flags] METHOD PATH [JSON]")
	}
	token := os.Getenv("ST_TOKEN")
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	}
	var tlsConf *tls.Config // nil: the system's trusted CAs
	if token == "" && *server == "" {
		// A saved "st admin login": the console's API, publicly trusted.
		c, err := adminlogin.Load()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return errors.New("not signed in: run st admin login, or set ST_SERVER with ST_TOKEN or ST_TOKEN_FILE")
			}
			return err
		}
		*server, token = c.Console+"/api", c.Token
	} else {
		if *server == "" {
			*server = "https://localhost:9443"
		}
		if token == "" {
			return errors.New("no admin token: set -token-file, ST_TOKEN_FILE or ST_TOKEN, or run st admin login")
		}
		if *pin == "" {
			return errors.New("no CA pin: set -ca-sha256 or ST_CA_SHA256 (printed by st server on first start)")
		}
	}
	u, err := url.Parse(strings.TrimRight(*server, "/") + rest[1])
	if err != nil {
		return err
	}
	if tlsConf == nil && *pin != "" {
		tlsConf = agent.PinnedTLSConfig(*pin, u.Hostname())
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
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf}}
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

func runAdminLogin(args []string) error {
	fs := flag.NewFlagSet("admin login", flag.ExitOnError)
	console := fs.String("console", os.Getenv("ST_CONSOLE"), "console URL, e.g. https://console.example.com (ST_CONSOLE)")
	org := fs.String("org", "", "sign in as an admin of this organization; leave out for provider staff")
	_ = fs.Parse(args)
	if *console == "" {
		return errors.New("usage: st admin login -console https://console.example.com [-org slug]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t, err := adminlogin.Login(ctx, adminlogin.Options{Console: *console, Org: *org, Open: func(u string) error {
		fmt.Println("Opening the browser to sign in. If it does not open, visit:")
		fmt.Println("  " + u)
		_ = openBrowser(u)
		return nil
	}})
	if err != nil {
		return err
	}
	if err := adminlogin.Save(adminlogin.Credentials{Console: strings.TrimRight(*console, "/"), Token: t.Token, ExpiresAt: t.ExpiresAt}); err != nil {
		return err
	}
	p, _ := adminlogin.Path()
	fmt.Printf("Signed in until %s. Token saved to %s.\n", t.ExpiresAt.Local().Format(time.DateTime), p)
	return nil
}

func openBrowser(u string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	case "darwin":
		return exec.Command("open", u).Start()
	default:
		return exec.Command("xdg-open", u).Start()
	}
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
