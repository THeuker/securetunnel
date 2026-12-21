package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// TestWatchReports checks what Watch tells the control plane on each poll:
// the version it applied, and why it rejected a newer one.
func TestWatchReports(t *testing.T) {
	var mu sync.Mutex
	var polls []url.Values
	version := 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		polls = append(polls, r.URL.Query())
		v := version
		mu.Unlock()
		if fmt.Sprint(v) == r.URL.Query().Get("after") {
			time.Sleep(20 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprintf(w, `{"version":%d}`, v)
	}))
	defer srv.Close()
	a := &Agent{dir: t.TempDir(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), state: State{Server: srv.URL}, client: srv.Client()}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.Watch(ctx, "/cfg", "cfg.json", func(b []byte) (int64, error) {
			switch string(b) {
			case `{"version":1}`:
				return 1, nil
			case `{"version":2}`:
				return 0, errors.New("route x: bad target")
			}
			return 3, nil
		})
		close(done)
	}()
	defer func() { cancel(); <-done }()

	waitFor := func(what string, ok func(url.Values) bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			var last []url.Values
			if len(polls) > 0 {
				last = polls[len(polls)-1:]
			}
			mu.Unlock()
			if len(last) == 1 && ok(last[0]) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("%s: polls %v", what, polls)
	}
	waitFor("first poll reports nothing applied", func(q url.Values) bool { return q.Get("applied") == "1" || q.Get("applied") == "-1" })
	waitFor("version 1 applied", func(q url.Values) bool {
		return q.Get("applied") == "1" && q.Get("error") == "" && q.Get("version") != ""
	})
	mu.Lock()
	version = 2
	mu.Unlock()
	waitFor("version 2 rejected", func(q url.Values) bool {
		return q.Get("applied") == "1" && q.Get("error") == "route x: bad target" && q.Get("after") == "2"
	})
	mu.Lock()
	version = 3
	mu.Unlock()
	waitFor("version 3 applied, error cleared", func(q url.Values) bool { return q.Get("applied") == "3" && !q.Has("error") })
}
