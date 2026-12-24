package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSetupLinkAndSession(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	tok, _ := s.NewSetupToken(ctx, -time.Second)
	if _, err := s.RedeemSetupToken(ctx, tok, time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired link: %v", err)
	}
	tok, _ = s.NewSetupToken(ctx, time.Hour)
	var won atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := s.RedeemSetupToken(ctx, tok, time.Hour); err == nil {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("one link gave %d sessions", won.Load())
	}

	tok, _ = s.NewSetupToken(ctx, time.Hour)
	sess, err := s.RedeemSetupToken(ctx, tok, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckSetupSession(ctx, sess); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session: %v", err)
	}
	if err := s.CheckSetupSession(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no session: %v", err)
	}

	// Without an email address the subject stands in, and signing in again
	// finds the same person.
	a, err := s.SetupAdmin(ctx, "Sub-1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.SetupAdmin(ctx, "Sub-1", "me@x.test", "Me")
	if err != nil || b.ID != a.ID {
		t.Fatalf("second sign-in: %+v %v", b, err)
	}
}
