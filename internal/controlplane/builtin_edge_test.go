package controlplane

import (
	"context"
	"errors"
	"testing"
)

func TestBuiltinEdgeHealth(t *testing.T) {
	var b builtinEdge
	if _, ok := b.status(context.Background(), 1); ok {
		t.Fatal("listed before it started")
	}

	failing := errors.New("connection refused")
	var probeErr error
	b.start(func(context.Context) error { return probeErr })
	b.applied(1, nil)
	e, ok := b.status(context.Background(), 1)
	if !ok || e.Health != "healthy" || !e.ConfigCurrent || e.LastSeen == nil {
		t.Fatalf("healthy: %+v", e)
	}
	seen := *e.LastSeen

	// The listener stops answering: unhealthy, and last contact stays put.
	probeErr = failing
	if e, _ = b.status(context.Background(), 1); e.Health != "unhealthy" || e.HealthError != failing.Error() || !e.LastSeen.Equal(seen) {
		t.Fatalf("probe failing: %+v", e)
	}

	// It answers again but rejects a newer config: still on version 1.
	probeErr = nil
	b.applied(2, errors.New("bad route"))
	if e, _ = b.status(context.Background(), 2); e.Health != "unhealthy" || e.ConfigError != "bad route" || e.ConfigCurrent || *e.ConfigVersion != 1 {
		t.Fatalf("config rejected: %+v", e)
	}
	b.applied(3, nil)
	if e, _ = b.status(context.Background(), 3); e.Health != "healthy" || e.ConfigError != "" || !e.ConfigCurrent {
		t.Fatalf("recovered: %+v", e)
	}

	b.stop()
	if _, ok := b.status(context.Background(), 3); ok {
		t.Fatal("listed after it stopped")
	}
}
