package edge

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	var l limiter
	now := time.Now()
	k := limitKey{'r', "acme/app", "user 1"}
	allowed := func(k limitKey, n int, at time.Time) (ok int) {
		for range n {
			if l.take(k, 60, at) == 0 {
				ok++
			}
		}
		return ok
	}
	if n := allowed(k, 100, now); n != 60 {
		t.Errorf("%d at once, want 60", n)
	}
	if w := l.take(k, 60, now); w != time.Second {
		t.Errorf("wait %s, want 1s", w)
	}
	if n := allowed(limitKey{'r', "acme/app", "user 2"}, 10, now); n != 10 {
		t.Errorf("another visitor: %d of 10", n)
	}
	if n := allowed(limitKey{'r', "acme/wiki", "user 1"}, 10, now); n != 10 {
		t.Errorf("another service: %d of 10", n)
	}
	// Refused requests cost nothing, so it comes back at the same pace.
	if n := allowed(k, 100, now.Add(10*time.Second)); n != 10 {
		t.Errorf("%d after 10 seconds, want 10", n)
	}
	if n := allowed(k, 100, now.Add(10*time.Minute)); n != 60 {
		t.Errorf("%d after a pause, want 60", n)
	}
	if n := 0; l.take(k, -1, now) != 0 {
		t.Errorf("no limit: %d", n)
	}
}

func TestLimiterIsBounded(t *testing.T) {
	var l limiter
	now := time.Now()
	for i := range limiterMax + 5000 {
		if l.take(limitKey{'r', "acme/app", fmt.Sprint(i)}, 60, now) != 0 {
			t.Fatalf("visitor %d refused", i)
		}
	}
	if len(l.full) > limiterMax {
		t.Errorf("remembers %d", len(l.full))
	}
	l.take(limitKey{'r', "acme/app", "later"}, 60, now.Add(time.Hour))
	if len(l.full) != 1 {
		t.Errorf("%d left an hour later", len(l.full))
	}
}

func TestGuesses(t *testing.T) {
	var l limiter
	now := time.Now()
	ip := netip.MustParseAddr("203.0.113.7")
	// A script with an old token does not shut out the others.
	for range 1000 {
		if l.guess("acme", ip, "old", false, now) != 0 {
			t.Fatal("a repeated wrong token is limited")
		}
	}
	if l.guess("acme", ip, "good", true, now) != 0 {
		t.Fatal("a right token is refused")
	}
	n := 0
	for i := range 100 {
		if l.guess("acme", ip, fmt.Sprint("guess", i), false, now) == 0 {
			n++
		}
	}
	if n != guessLimit-1 {
		t.Errorf("%d guesses, want %d", n, guessLimit-1)
	}
	if l.guess("acme", ip, "good", true, now) == 0 {
		t.Error("a guess that is right goes through")
	}
	if l.guess("globex", ip, "good", true, now) != 0 || l.guess("acme", netip.MustParseAddr("203.0.113.8"), "good", true, now) != 0 {
		t.Error("another organization or address is shut out")
	}
}

func TestAddressKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.7", "::ffff:203.0.113.7": "203.0.113.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64", "fe80::1%eth0": "fe80::/64",
	} {
		if got := addressKey(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
