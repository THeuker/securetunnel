package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/store"
)

// dbPath reads a server config for where its database is.
func dbPath(cfgPath string) (string, error) {
	var f serverFile
	if err := decodeYAML(cfgPath, &f); err != nil {
		return "", err
	}
	dir := f.DataDir
	if dir == "" {
		dir = "data"
	}
	return filepath.Join(dir, "securetunnel.db"), nil
}

// runBackup copies the control plane's database while it runs.
func runBackup(args []string) error {
	fs := flag.NewFlagSet("server backup", flag.ExitOnError)
	cfgPath := fs.String("config", "server.yaml", "the server's config file, for data_dir")
	out := fs.String("out", "", "file to write; must not exist")
	_ = fs.Parse(args)
	if *out == "" {
		*out = "securetunnel-" + time.Now().UTC().Format("20060102-150405") + ".db"
	}
	db, err := dbPath(*cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	v, err := store.Backup(ctx, db, *out)
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	fi, _ := os.Stat(*out)
	fmt.Printf("Wrote %s (%d bytes, schema version %d).\n", *out, fi.Size(), v)
	fmt.Println("It holds the CA and signing keys and every secret: store it encrypted, and only where admins can read it.")
	return nil
}

// runRestore puts a backup in place of the database. The server must be
// stopped; the current database is set aside, not deleted.
func runRestore(args []string) error {
	fs := flag.NewFlagSet("server restore", flag.ExitOnError)
	cfgPath := fs.String("config", "server.yaml", "the server's config file, for data_dir")
	from := fs.String("from", "", "backup file written by st server backup")
	_ = fs.Parse(args)
	if *from == "" {
		return errors.New("usage: st server restore -config server.yaml -from FILE, with the server stopped")
	}
	db, err := dbPath(*cfgPath)
	if err != nil {
		return err
	}
	aside, err := store.Restore(context.Background(), *from, db)
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	fmt.Printf("Restored %s to %s.\n", *from, db)
	if aside != "" {
		fmt.Printf("The database it replaced is at %s; delete it once the server runs well.\n", aside)
	}
	return nil
}

// runHealth checks a health URL. Loopback addresses are checked without
// certificate verification, since the API's certificate is from the
// internal CA: it is for container and service health checks.
// serverHealthURL is what "st health" checks when the state directory holds
// no enrolled identity: the control plane in the same container.
const serverHealthURL = "https://127.0.0.1:9443/v1/health"

// runHealth checks a URL, or with none, whatever runs from the state
// directory (-dir, default the working directory, /data in the image): a
// connector by the status it notes there, otherwise the control plane on
// its local port. So the image has one health check for every role.
func runHealth(args []string) error {
	if len(args) == 1 && !strings.HasPrefix(args[0], "-") {
		return healthURL(args[0])
	}
	fs := flag.NewFlagSet("health", flag.ExitOnError)
	dir := fs.String("dir", ".", "state directory of a connector, or of the control plane")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("usage: st health [URL | -dir DIR]")
	}
	switch agent.Kind(*dir) {
	case pki.KindConnector:
		if err := connector.Health(*dir); err != nil {
			return err
		}
		fmt.Println("ok")
		return nil
	case pki.KindEdge:
		return errors.New("for an edge, give its health URL, e.g. st health https://127.0.0.1/.st/health")
	}
	return healthURL(serverHealthURL)
}

func healthURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%q is not an http or https URL", raw)
	}
	tr := &http.Transport{}
	if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	resp, err := c.Get(u.String())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", resp.Status, b)
	}
	fmt.Printf("%s", b)
	return nil
}
