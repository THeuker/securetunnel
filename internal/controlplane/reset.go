package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/store"
)

// A reset takes the server back to its first start: a new database, with a
// new CA, keys and bootstrap token, waiting to be set up. It starts with a
// request, a file in the data directory, from the console or from "st
// server reset". The running server notices it, stops and calls Reset; a
// server that is not running does so when it starts. The file goes last, so
// a reset that was cut short is done again.
//
// The domain, server.yaml and the certificates for the server's own names
// stay. Let's Encrypt gives out only a few certificates a week for the same
// name, so without them a second or third reset could leave the console
// unreachable for days.

const (
	databaseFile    = "securetunnel.db"
	resetFile       = "reset.json"
	resetCopyPrefix = "securetunnel-before-reset-"
)

// ErrResetPending means a reset was asked for already.
var ErrResetPending = errors.New("a reset is under way already")

// DatabasePath is where the database is in a data directory.
func DatabasePath(dataDir string) string { return filepath.Join(dataDir, databaseFile) }

type resetRequest struct {
	By         string    `json:"by"`
	At         time.Time `json:"at"`
	KeepCopies bool      `json:"keep_copies"`
	// SetupToken is the stored form of the new setup link's token.
	SetupToken string `json:"setup_token"`
}

// RequestReset asks the server that uses dataDir to reset itself. With
// keepCopy it first writes a copy of the database, to undo the reset with;
// without it, the reset also deletes the copies that earlier resets and
// restores left. It returns the copy and the token of the setup link that
// works afterwards.
func RequestReset(ctx context.Context, dataDir, by string, keepCopy bool) (copyPath, setupToken string, err error) {
	if ResetRequested(dataDir) {
		return "", "", ErrResetPending
	}
	at := time.Now().UTC()
	if keepCopy {
		copyPath = filepath.Join(dataDir, resetCopyPrefix+at.Format("20060102-150405")+".db")
		if _, err := store.Backup(ctx, DatabasePath(dataDir), copyPath); err != nil {
			return "", "", fmt.Errorf("nothing was reset, because the copy failed: %w", err)
		}
	}
	setupToken, stored := store.NewSetupSecret(setupLinkLifetime)
	b, _ := json.Marshal(resetRequest{By: by, At: at, KeepCopies: keepCopy, SetupToken: stored})
	path := filepath.Join(dataDir, resetFile)
	if err = os.WriteFile(path+".tmp", b, 0o600); err == nil {
		err = os.Rename(path+".tmp", path)
	}
	if err != nil {
		os.Remove(path + ".tmp")
		if copyPath != "" {
			os.Remove(copyPath)
		}
		return "", "", err
	}
	return copyPath, setupToken, nil
}

// ResetRequested says whether a reset is waiting in dataDir.
func ResetRequested(dataDir string) bool {
	_, err := os.Stat(filepath.Join(dataDir, resetFile))
	return err == nil
}

// Reset carries out the reset that was requested. No server may be using
// the data directory. certs is the built-in edge's certificate storage, ""
// if it has none; certificates for keep and the server's own names stay.
func Reset(cfg Config, certs string, keep []string, log *slog.Logger) error {
	path := filepath.Join(cfg.DataDir, resetFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reset: %w", err)
	}
	var req resetRequest
	if err := json.Unmarshal(b, &req); err != nil {
		return fmt.Errorf("reset: %s: %w", path, err)
	}
	log.Warn("resetting to a new installation", "by", req.By, "requested", req.At.Format(time.RFC3339), "copies_kept", req.KeepCopies)

	db := DatabasePath(cfg.DataDir)
	remove := []string{db, db + "-wal", db + "-shm", filepath.Join(cfg.DataDir, adminTokenFile)}
	if !req.KeepCopies {
		for _, pattern := range []string{resetCopyPrefix + "*.db", databaseFile + "*.before-restore-*", databaseFile + ".restoring"} {
			found, _ := filepath.Glob(filepath.Join(cfg.DataDir, pattern))
			remove = append(remove, found...)
		}
	}
	for _, f := range remove {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("reset: %w", err)
		}
	}

	s, err := Open(cfg, log)
	if err != nil {
		return fmt.Errorf("reset: %w", err)
	}
	defer s.Close()
	if certs != "" {
		keep = append([]string{s.EdgeHostname(), s.consoleHost}, keep...)
		if u, err := url.Parse(s.cfg.AuthURL); err == nil {
			keep = append(keep, u.Hostname())
		}
		if err := dropCertificates(certs, keep); err != nil {
			return fmt.Errorf("reset: %w", err)
		}
	}
	ctx := context.Background()
	if err := s.store.PutSetupToken(ctx, req.SetupToken); err != nil {
		return fmt.Errorf("reset: %w", err)
	}
	s.audit(ctx, "server", "", "server.reset", "", "everything before this was erased")
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("reset: %w", err)
	}
	log.Info("reset done")
	return nil
}

// dropCertificates deletes the stored certificates of every name not in
// keep. The storage holds certificates/<issuer>/<name>/.
func dropCertificates(storage string, keep []string) error {
	dirs, _ := filepath.Glob(filepath.Join(storage, "certificates", "*", "*"))
	for _, d := range dirs {
		if slices.ContainsFunc(keep, func(k string) bool { return strings.EqualFold(k, filepath.Base(d)) }) {
			continue
		}
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	// Cached revocation answers, by name; the edge asks for them again.
	return os.RemoveAll(filepath.Join(storage, "ocsp"))
}

// Retire empties the server before a reset, so that edges elsewhere drop
// what it published. They would otherwise keep serving from their last
// config, because the server that comes back is a stranger to them.
func (s *Server) Retire(ctx context.Context) {
	orgs, err := s.store.ListOrgs(ctx)
	if err != nil {
		s.log.Warn("reset: list organizations", "err", err)
	}
	for _, o := range orgs {
		if _, err := s.store.DeleteOrg(ctx, o); err != nil {
			s.log.Warn("reset: take an organization down", "org", o.Slug, "err", err)
		}
	}
	s.changed(ctx)
}

// reset is for a staff admin in person. An API token cannot do it: those
// are kept in scripts and other systems, and this erases everything.
func (s *Server) reset(w http.ResponseWriter, r *http.Request, actor string) {
	if actorOf(r).AdminID == "" {
		writeErr(w, http.StatusForbidden, "an API token cannot reset the server; sign in as a staff admin, or run on the server: st server reset")
		return
	}
	var in api.ResetRequest
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !strings.EqualFold(strings.TrimSpace(in.Confirm), s.consoleHost) {
		writeErr(w, http.StatusBadRequest, "to confirm, give the console's hostname: "+s.consoleHost)
		return
	}
	s.resetMu.Lock()
	defer s.resetMu.Unlock()
	// Before the copy, so the copy's audit log ends with it.
	s.audit(r.Context(), actor, "", "server.reset", "", "requested in the console")
	copyPath, tok, err := RequestReset(r.Context(), s.cfg.DataDir, actor, in.KeepCopy)
	if errors.Is(err, ErrResetPending) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.log.Error("reset", "err", err)
		writeErr(w, http.StatusInternalServerError, "the server could not be reset, and nothing was changed; see its log")
		return
	}
	out := api.ResetResult{SetupURL: s.cfg.ConsoleURL + "/setup#" + tok}
	if copyPath != "" {
		out.Copy = filepath.Base(copyPath)
	}
	writeJSON(w, http.StatusAccepted, out)
}
