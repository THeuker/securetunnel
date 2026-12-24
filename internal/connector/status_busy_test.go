package connector

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Windows refuses to replace a file while someone reads it, such as "st
// health". The new status must still get there.
func TestStatusWhileBeingRead(t *testing.T) {
	c := &Connector{cfg: Config{StateDir: t.TempDir()}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.writeStatus()
	f, err := os.Open(filepath.Join(c.cfg.StateDir, StatusFile))
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { f.Close() })
	c.tunnels.Store(1)
	c.writeStatus()
	if err := Health(c.cfg.StateDir); err != nil {
		t.Fatalf("after a write during a read: %v", err)
	}
}
