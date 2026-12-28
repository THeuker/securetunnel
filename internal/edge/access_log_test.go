package edge

import (
	"fmt"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// Someone who sprays an edge with made-up requests must not push users out
// of the log, nor fill it.
func TestAccessEventsAreBounded(t *testing.T) {
	var a accessEvents
	now := time.Now()
	const n = 5000
	for i := range n {
		a.note(api.AccessEvent{Org: "acme", Resource: "app", Client: fmt.Sprint(i), Outcome: api.AccessRefused, Reason: "x", Path: fmt.Sprint("/", i), Time: now, Until: now, Count: 1})
	}
	a.note(api.AccessEvent{Org: "acme", Resource: "app", Who: "alice", Client: "c", Outcome: api.AccessOpened, Status: 200, Time: now, Until: now, Count: 1})
	events, dropped := a.take()
	total, alice := 0, 0
	for _, e := range events {
		if e.Who == "alice" {
			alice++
			continue
		}
		total += e.Count
	}
	if len(events) != accessLogStrangers+2 || total != n || alice != 1 || dropped != 0 {
		t.Errorf("%d events, %d requests, alice %d, dropped %d", len(events), total, alice, dropped)
	}
	if e, _ := a.take(); len(e) != 0 {
		t.Error("taken twice")
	}
}
