package edge

import (
	"testing"
	"time"
)

func TestMayHurry(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		ago     time.Duration
		hurried bool
		want    bool
	}{{time.Minute, false, false}, {4 * time.Minute, false, true}, {4 * time.Minute, true, false}, {21 * time.Minute, true, true}} {
		if got := (&managedHost{asked: now.Add(-c.ago), hurried: c.hurried}).mayHurry(now); got != c.want {
			t.Errorf("%v ago, hurried %v: %v", c.ago, c.hurried, got)
		}
	}
}
