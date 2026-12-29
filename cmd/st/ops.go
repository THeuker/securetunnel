package main

import (
	"bufio"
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
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/remoteedge"
	"github.com/THeuker/securetunnel/internal/store"
)

// dbPath reads a server config for where its database is.
func dbPath(cfgPath string) (string, error) {
	f, err := loadServer(cfgPath)
	if err != nil {
		return "", err
	}
	dir := f.DataDir
	if dir == "" {
		dir = "data"
	}
	return controlplane.DatabasePath(dir), nil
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

// resetWait is how long "st server reset" waits for the server to come back.
var resetWait = time.Minute

// runReset asks the server to erase everything and start over. The running
// server does it; one that is stopped does it when it starts.
func runReset(args []string, in io.Reader) error {
	fs := flag.NewFlagSet("server reset", flag.ExitOnError)
	cfgPath := fs.String("config", "server.yaml", "the server's config file, for data_dir")
	noCopy := fs.Bool("no-copy", false, "keep no copy, and delete those of earlier resets and restores: this cannot be undone")
	yes := fs.Bool("yes", false, "do not ask")
	_ = fs.Parse(args)
	f, err := loadServer(*cfgPath)
	if err != nil {
		return err
	}
	db, err := dbPath(*cfgPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(db); err != nil {
		return fmt.Errorf("there is nothing to reset: %w", err)
	}
	dir, err := filepath.Abs(filepath.Dir(db))
	if err != nil {
		return err
	}
	if !*yes {
		word := "reset"
		if u, err := url.Parse(f.ConsoleURL); err == nil && u.Hostname() != "" {
			word = u.Hostname()
		}
		fmt.Println("This erases every organization, connector, service, user, admin and setting, and the audit log.")
		fmt.Println("Everyone is signed out, and connectors and remote edges must be enrolled again.")
		fmt.Println("The domain, the server's config file and backups you made yourself stay.")
		if *noCopy {
			fmt.Println("No copy is kept, and copies of earlier resets and restores are deleted: this cannot be undone.")
		} else {
			fmt.Printf("A copy of the database, with all its secrets, stays in %s.\n", dir)
		}
		fmt.Printf("\nType %s to go on: ", word)
		line, _ := bufio.NewReader(in).ReadString('\n')
		if !strings.EqualFold(strings.TrimSpace(line), word) {
			return errors.New("not confirmed; nothing was reset (without a terminal, add -yes)")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	copyPath, tok, err := controlplane.RequestReset(ctx, dir, "st server reset", !*noCopy)
	if err != nil {
		return err
	}
	if copyPath != "" {
		fmt.Printf("\nWrote a copy to %s. To undo the reset, stop the server and run: st server restore -from %s\n", copyPath, copyPath)
	}
	fmt.Println("Resetting…")
	for end := time.Now().Add(resetWait); controlplane.ResetRequested(dir); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			fmt.Println("The server has not done it yet. If it is not running, it resets when it starts; otherwise see its log.")
			break
		}
	}
	if f.ConsoleURL == "" {
		fmt.Printf("\nThe new admin API token is in %s.\n", filepath.Join(dir, "admin-token"))
		return nil
	}
	fmt.Printf("\nSet up SecureTunnel in your browser:\n\n  %s/setup#%s\n\n", strings.TrimRight(f.ConsoleURL, "/"), tok)
	fmt.Println("The link works once, for 24 hours. Keep it to yourself.")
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
	dir := fs.String("dir", ".", "state directory of a connector or edge, or of the control plane")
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
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := remoteedge.Health(ctx, *dir); err != nil {
			return err
		}
		fmt.Println("ok")
		return nil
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
