package connector

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// StatusFile is where an enrolled connector notes, in its state directory,
// how many tunnels it has open. "st health" reads it, so a container's
// health check needs no port and no shell.
const StatusFile = "status.json"

// statusEvery is how often the connector rewrites the file while it runs;
// statusStale is when Health stops believing it.
const (
	statusEvery = 30 * time.Second
	statusStale = 3 * statusEvery
)

// Status is the content of StatusFile.
type Status struct {
	Tunnels int       `json:"tunnels"`
	Updated time.Time `json:"updated"`
}

func (c *Connector) writeStatus() {
	if c.cfg.StateDir == "" {
		return
	}
	c.statusMu.Lock()
	defer c.statusMu.Unlock()
	b, _ := json.Marshal(Status{Tunnels: int(c.tunnels.Load()), Updated: time.Now().UTC()})
	path := filepath.Join(c.cfg.StateDir, StatusFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		c.log.Debug("write status", "err", err)
		return
	}
	// Windows refuses this while someone reads the file, for a moment.
	err := os.Rename(tmp, path)
	for i := 0; err != nil && i < 10; i++ {
		time.Sleep(20 * time.Millisecond)
		err = os.Rename(tmp, path)
	}
	if err != nil {
		c.log.Debug("write status", "err", err)
	}
}

// Health reports whether the connector with state in dir has a tunnel to
// its edge, by what it last noted there.
func Health(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, StatusFile))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("the connector has not started yet")
	}
	if err != nil {
		return err
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("%s: %w", StatusFile, err)
	}
	if age := time.Since(st.Updated); age > statusStale {
		return fmt.Errorf("the connector last noted its status %s ago", age.Round(time.Second))
	}
	if st.Tunnels == 0 {
		return errors.New("no tunnel to the edge")
	}
	return nil
}
