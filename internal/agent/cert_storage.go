package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/THeuker/securetunnel/internal/api"
)

// StoragePath is where edges share certificates.
const StoragePath = "/v1/edge/storage"

// CertStorage is the certificate storage that all edges share, at the
// control plane. A copy of the certificates stays here, so the edge goes on,
// and can restart, while the control plane is away. New certificates and
// renewals wait until it is back.
type CertStorage struct {
	a     *Agent
	local certmagic.FileStorage

	mu    sync.Mutex
	away  time.Time         // until when not to ask, after a failure
	alone bool              // the control plane is too old to share
	held  map[string]func() // locks, with what stops keeping them
}

const (
	storageTimeout = 5 * time.Second
	storageRetry   = 20 * time.Second // after a failure, before reads try again
	lockRetry      = time.Second
)

var errAway = errors.New("the control plane did not answer just now")

// CertStorage returns the shared storage, with the copy in dir.
func (a *Agent) CertStorage(dir string) *CertStorage {
	return &CertStorage{a: a, local: certmagic.FileStorage{Path: dir}, held: map[string]func(){}}
}

func (s *CertStorage) String() string { return "shared:" + s.local.Path }

func (s *CertStorage) isAlone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alone
}

// call asks the control plane. ok is false if it does not share, and the
// local directory is all there is.
func (s *CertStorage) call(ctx context.Context, in api.StorageRequest) (out api.StorageResponse, ok bool, err error) {
	read := in.Op == "load" || in.Op == "exists" || in.Op == "list" || in.Op == "stat"
	s.mu.Lock()
	alone, away := s.alone, read && time.Now().Before(s.away)
	s.mu.Unlock()
	if alone {
		return out, false, nil
	}
	if away {
		return out, true, errAway
	}
	body, err := json.Marshal(in)
	if err != nil {
		return out, true, err
	}
	rctx, cancel := context.WithTimeout(ctx, storageTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, s.a.state.Server+StoragePath, bytes.NewReader(body))
	if err != nil {
		return out, true, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.a.client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			s.mu.Lock()
			s.away = time.Now().Add(storageRetry)
			s.mu.Unlock()
		}
		return out, true, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return out, true, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return out, true, json.Unmarshal(b, &out)
	case http.StatusNotFound:
		s.mu.Lock()
		s.alone = true
		s.mu.Unlock()
		s.a.log.Warn("this control plane does not share certificates yet; update it, so that its edges do")
		return out, false, nil
	}
	return out, true, apiError(resp.StatusCode, b)
}

// copied says whether a key is worth a copy: not the traces of a request for
// a certificate.
func copied(key string) bool {
	return strings.HasPrefix(key, "certificates/") || strings.HasPrefix(key, "ocsp/")
}

func (s *CertStorage) Load(ctx context.Context, key string) ([]byte, error) {
	out, ok, err := s.call(ctx, api.StorageRequest{Op: "load", Key: key})
	switch {
	case !ok:
		return s.local.Load(ctx, key)
	case err != nil:
		if b, lerr := s.local.Load(ctx, key); lerr == nil && copied(key) {
			return b, nil
		}
		return nil, err // not ErrNotExist: that would ask for a new certificate
	case !out.Found:
		return nil, fs.ErrNotExist
	}
	if copied(key) {
		if old, err := s.local.Load(ctx, key); err != nil || !bytes.Equal(old, out.Value) {
			if err := s.local.Store(ctx, key, out.Value); err != nil {
				s.a.log.Warn("copy a certificate", "key", key, "err", err)
			}
		}
	}
	return out.Value, nil
}

func (s *CertStorage) Store(ctx context.Context, key string, value []byte) error {
	_, ok, err := s.call(ctx, api.StorageRequest{Op: "store", Key: key, Value: value})
	if err != nil {
		return err
	}
	if ok && !copied(key) {
		return nil
	}
	return s.local.Store(ctx, key, value)
}

func (s *CertStorage) Delete(ctx context.Context, key string) error {
	if _, _, err := s.call(ctx, api.StorageRequest{Op: "delete", Key: key}); err != nil {
		return err
	}
	return s.local.Delete(ctx, key)
}

func (s *CertStorage) Exists(ctx context.Context, key string) bool {
	out, ok, err := s.call(ctx, api.StorageRequest{Op: "exists", Key: key})
	if !ok || err != nil {
		return s.local.Exists(ctx, key)
	}
	return out.Found
}

func (s *CertStorage) List(ctx context.Context, prefix string, recursive bool) ([]string, error) {
	out, ok, err := s.call(ctx, api.StorageRequest{Op: "list", Key: prefix, Recursive: recursive})
	if !ok || err != nil {
		return s.local.List(ctx, prefix, recursive)
	}
	if !out.Found {
		return nil, fs.ErrNotExist
	}
	return out.Keys, nil
}

func (s *CertStorage) Stat(ctx context.Context, key string) (certmagic.KeyInfo, error) {
	out, ok, err := s.call(ctx, api.StorageRequest{Op: "stat", Key: key})
	if !ok || err != nil {
		return s.local.Stat(ctx, key)
	}
	if !out.Found {
		return certmagic.KeyInfo{}, fs.ErrNotExist
	}
	return certmagic.KeyInfo{Key: key, Modified: out.Modified, Size: out.Size, IsTerminal: out.Terminal}, nil
}

// Lock waits for its turn, so that two edges do not request the same
// certificate at once.
func (s *CertStorage) Lock(ctx context.Context, name string) error {
	for {
		out, ok, err := s.call(ctx, api.StorageRequest{Op: "lock", Key: name})
		if !ok {
			return s.local.Lock(ctx, name)
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		_, mine := s.held[name] // by another request in this process
		if out.Found && !mine {
			keep, stop := context.WithCancel(context.Background())
			done := make(chan struct{})
			s.held[name] = func() { stop(); <-done }
			s.mu.Unlock()
			go func() { defer close(done); s.keep(keep, name) }()
			return nil
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(lockRetry):
		}
	}
}

func (s *CertStorage) keep(ctx context.Context, name string) {
	t := time.NewTicker(api.StorageLease / 3)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, _, err := s.call(ctx, api.StorageRequest{Op: "lock", Key: name}); err != nil && ctx.Err() == nil {
				s.a.log.Warn("keep a certificate lock", "lock", name, "err", err)
			}
		}
	}
}

func (s *CertStorage) Unlock(ctx context.Context, name string) error {
	if s.isAlone() {
		return s.local.Unlock(ctx, name)
	}
	s.mu.Lock()
	stop := s.held[name]
	s.mu.Unlock()
	if stop != nil {
		stop() // first: keeping it after unlocking would lock it again
	}
	_, _, err := s.call(context.WithoutCancel(ctx), api.StorageRequest{Op: "unlock", Key: name})
	s.mu.Lock()
	delete(s.held, name)
	s.mu.Unlock()
	return err
}

// Share hands over, once, what an edge from before v0.1.19 kept to itself, so
// that it does not request all its certificates again.
func (s *CertStorage) Share(ctx context.Context) error {
	const marker = "shared"
	if s.local.Exists(ctx, marker) {
		return nil
	}
	keys, err := s.local.List(ctx, "certificates", true)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	n := 0
	for _, k := range keys {
		k = filepath.ToSlash(k)
		if i, err := s.local.Stat(ctx, k); err != nil || !i.IsTerminal {
			continue
		}
		out, ok, err := s.call(ctx, api.StorageRequest{Op: "exists", Key: k})
		if err != nil || !ok {
			return err
		}
		if out.Found {
			continue
		}
		b, err := s.local.Load(ctx, k)
		if err != nil {
			return err
		}
		if _, _, err := s.call(ctx, api.StorageRequest{Op: "store", Key: k, Value: b}); err != nil {
			return err
		}
		n++
	}
	if n > 0 {
		s.a.log.Info("shared this edge's certificates with the others", "files", n)
	}
	return s.local.Store(ctx, marker, []byte("1"))
}

// settingsCache is the edge's copy of EdgeSettings.
const settingsCache = "edge-settings.json"

// EdgeSettings asks the control plane how its edges get certificates, or
// goes by its last answer.
func (a *Agent) EdgeSettings(ctx context.Context) (api.EdgeSettings, error) {
	var out api.EdgeSettings
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.state.Server+"/v1/edge/settings", nil)
	if err != nil {
		return out, err
	}
	if err = do(a.client, req, &out); err == nil {
		b, _ := json.Marshal(out)
		if err := writeAtomic(a.path(settingsCache), b, 0o600); err != nil {
			a.log.Warn("cache settings", "err", err)
		}
		return out, nil
	}
	b, rerr := readFile(a.path(settingsCache))
	if rerr != nil || json.Unmarshal(b, &out) != nil {
		return out, err
	}
	a.log.Warn("control plane unreachable; using the last settings", "err", slog.StringValue(err.Error()))
	return out, nil
}
