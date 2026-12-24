package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/edge"
)

// loadServer reads server.yaml. With a domain, in the file or in ST_DOMAIN,
// every address the file leaves out follows from it, and the file itself
// is optional.
func loadServer(path string) (serverFile, error) {
	var f serverFile
	domain := os.Getenv("ST_DOMAIN")
	err := decodeYAML(path, &f)
	if domain != "" && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, io.EOF)) {
		err = nil
	}
	if err != nil {
		return f, err
	}
	// Without a file the data is in the working directory, /data in the
	// image. It must stay there when someone adds a file for one setting.
	if domain != "" && f.DataDir == "" {
		f.DataDir = "."
	}
	if f.Domain == "" {
		f.Domain = domain
	}
	if f.Domain == "" {
		return f, nil
	}
	if err := f.Config.FillFromDomain(); err != nil {
		return f, err
	}
	fillEdge(&f)
	return f, nil
}

// fillEdge completes the embedded edge for a domain: its own hostname, the
// usual ports and certificates from Let's Encrypt.
func fillEdge(f *serverFile) {
	if f.Edge == nil {
		f.Edge = &edge.Config{}
	}
	e := f.Edge
	if e.Hostname == "" {
		e.Hostname = "edge." + f.Domain
	}
	if e.Listen.HTTPS == "" {
		e.Listen.HTTPS = ":443"
		if e.Listen.HTTP == "" {
			e.Listen.HTTP = ":80"
		}
	}
	if e.TLS.Mode == "" {
		e.TLS.Mode = "acme"
	}
	if e.TLS.Mode != "acme" {
		return
	}
	if e.TLS.ACME.Email == "" {
		e.TLS.ACME.Email = os.Getenv("ST_ACME_EMAIL")
	}
	if e.TLS.ACME.CA == "" {
		e.TLS.ACME.CA = os.Getenv("ST_ACME_CA") // for tests against the staging CA
	}
	if e.TLS.ACME.Storage == "" {
		e.TLS.ACME.Storage = filepath.Join(f.DataDir, "certs")
	}
}

// setupHint says how to get a setup link. The link itself stays out of the
// log: whoever opens it can become an admin, and logs often go elsewhere.
func setupHint(cfgPath string) string {
	cmd := "st server setup-link -config " + cfgPath
	return "\nStaff cannot sign in yet. For a one-time link to set that up in your browser, run on this server:\n\n  " +
		cmd + "\n\nor with Docker Compose:\n\n  docker compose exec securetunnel " + cmd + "\n\n"
}

// runSetupLink prints a new one-time link to set up the instance in the
// browser, or once it is set up, to repair staff sign-in.
func runSetupLink(args []string) error {
	fl := flag.NewFlagSet("server setup-link", flag.ExitOnError)
	cfgPath := fl.String("config", "server.yaml", "the server's config file")
	_ = fl.Parse(args)
	f, err := loadServer(*cfgPath)
	if err != nil {
		return err
	}
	db, err := dbPath(*cfgPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(db); err != nil {
		return fmt.Errorf("no database yet: start the server first: %w", err)
	}
	srv, err := controlplane.Open(f.Config, slog.New(slog.DiscardHandler))
	if err != nil {
		return err
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	link, err := srv.SetupLink(ctx)
	if err != nil {
		return err
	}
	if srv.SetupNeeded(ctx) {
		fmt.Printf("Set up SecureTunnel in your browser:\n\n  %s\n\n", link)
	} else {
		fmt.Printf("Repair staff sign-in in your browser. Whoever signs in through this link becomes a staff admin:\n\n  %s\n\n", link)
	}
	fmt.Println("The link works once, for 24 hours, and replaces any earlier one. Keep it to yourself.")
	return nil
}
