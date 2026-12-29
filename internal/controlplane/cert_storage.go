package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
)

// Edges share one storage for certificates and what is needed to get them:
// the directory of the control plane's own edge. So a certificate is
// requested once, by any edge, and the answer to the authority's question can
// come from another edge than the one that asked, whichever DNS leads to.

// certStorage serves that directory to the other edges.
type certStorage struct {
	files certmagic.FileStorage
	mu    sync.Mutex
	locks map[string]*lease
}

// lease is a lock that another edge holds.
type lease struct {
	edge  string
	timer *time.Timer // ends it if the edge goes away; nil while it is taken
}

const storageBodyMax = 4 << 20

// storageKey is what certmagic uses as keys. Nothing else may be read or
// written here, and nothing outside the directory.
var storageKey = regexp.MustCompile(`^((certificates|acme|ocsp)(/[A-Za-z0-9@_+.*-]+)*|rw_test_[0-9]+)$`)

func validStorageKey(k string) bool {
	return len(k) <= 1024 && storageKey.MatchString(k) && path.Clean(k) == k && !strings.Contains(k, "..")
}

func (s *Server) edgeStorage(w http.ResponseWriter, r *http.Request, m machine) {
	if m.id.Kind != pki.KindEdge {
		writeErr(w, http.StatusForbidden, "edges only")
		return
	}
	var in api.StorageRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, storageBodyMax)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	lock := in.Op == "lock" || in.Op == "unlock"
	if lock && (in.Key == "" || len(in.Key) > 1024) || !lock && !validStorageKey(in.Key) {
		writeErr(w, http.StatusBadRequest, "not a key of the certificate storage")
		return
	}
	out, err := s.certs.do(r.Context(), m.id.Name, in)
	if errors.Is(err, fs.ErrNotExist) {
		out, err = api.StorageResponse{}, nil
	}
	if err != nil {
		s.log.Error("certificate storage", "edge", m.id.Name, "op", in.Op, "key", in.Key, "err", err)
		writeErr(w, http.StatusInternalServerError, "certificate storage: "+in.Op+" failed")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *certStorage) do(ctx context.Context, edge string, in api.StorageRequest) (out api.StorageResponse, err error) {
	switch in.Op {
	case "load":
		out.Value, err = c.files.Load(ctx, in.Key)
	case "store":
		err = c.files.Store(ctx, in.Key, in.Value)
	case "delete":
		err = c.files.Delete(ctx, in.Key)
	case "exists":
		return api.StorageResponse{Found: c.files.Exists(ctx, in.Key)}, nil
	case "list":
		out.Keys, err = c.files.List(ctx, in.Key, in.Recursive)
		for i, k := range out.Keys {
			out.Keys[i] = filepath.ToSlash(k) // Windows
		}
	case "stat":
		var i certmagic.KeyInfo
		i, err = c.files.Stat(ctx, in.Key)
		out.Modified, out.Size, out.Terminal = i.Modified, i.Size, i.IsTerminal
	case "lock":
		out.Found, err = c.lock(ctx, edge, in.Key)
		return out, err
	case "unlock":
		c.unlock(edge, in.Key)
	default:
		return out, errors.New("unknown operation")
	}
	out.Found = err == nil
	return out, err
}

// lock takes a lock for an edge, or keeps the one it has.
func (c *certStorage) lock(ctx context.Context, edge, key string) (bool, error) {
	c.mu.Lock()
	if l := c.locks[key]; l != nil {
		defer c.mu.Unlock()
		mine := l.edge == edge && l.timer != nil
		if mine {
			l.timer.Reset(api.StorageLease)
		}
		return mine, nil
	}
	if c.locks == nil {
		c.locks = map[string]*lease{}
	}
	l := &lease{edge: edge}
	c.locks[key] = l
	c.mu.Unlock()

	// The edge in this process locks the same files. The request may end
	// while this waits; the lock must not be left behind then.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	ok, err := c.files.TryLock(ctx, key)
	if errors.Is(err, context.DeadlineExceeded) {
		err = nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || !ok {
		delete(c.locks, key)
		return false, err
	}
	l.timer = time.AfterFunc(api.StorageLease, func() { c.release(key, l) })
	return true, nil
}

func (c *certStorage) unlock(edge, key string) {
	c.mu.Lock()
	l := c.locks[key]
	c.mu.Unlock()
	if l != nil && l.edge == edge {
		c.release(key, l)
	}
}

func (c *certStorage) release(key string, l *lease) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locks[key] != l || l.timer == nil {
		return
	}
	l.timer.Stop()
	delete(c.locks, key)
	_ = c.files.Unlock(context.Background(), key)
}

func (c *certStorage) close() {
	c.mu.Lock()
	held := make(map[string]*lease, len(c.locks))
	for k, l := range c.locks {
		held[k] = l
	}
	c.mu.Unlock()
	for k, l := range held {
		c.release(k, l)
	}
}
